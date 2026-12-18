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
  const page = await browser.newPage({ locale:'en-US' });
  await page.route('**/*', route => {
    const u = new URL(route.request().url());
    const file = path.resolve(dist, u.pathname === '/' ? 'index.html' : '.' + u.pathname);
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  await page.addInitScript(() => {
    window.balanceRig = { current: null, delayed: null, next: false };
    balanceRig.sends = 0;
    window.__SAT_STATUS_LOADED = true;
    window.__TAURI__ = { core: { invoke: async (cmd,args) => {
      if (cmd === 'wallet_asset_send_quote') return {asset:'USDM',atomic:args.atomic,pieces:1,max_fee_atomic:100000};
      if (cmd === 'wallet_send') balanceRig.sends++;
      if (cmd === 'wallet_support_fee') return { on: false };
      if (cmd === 'wallet_balance') {
        if (document.querySelector('#btnSend')?.dataset.busy && balanceRig.queue) {
          balanceRig.requests++;
          if (balanceRig.queue.length) {
            const reply = balanceRig.queue.shift();
            if (reply === 'delay') return new Promise(resolve => { balanceRig.delayed = resolve; });
            return reply;
          }
        }
        if (balanceRig.next) {
          balanceRig.next = false;
          return new Promise(resolve => { balanceRig.delayed = resolve; });
        }
        if (balanceRig.current === null) throw new Error('offline');
        return balanceRig.current;
      }
      if (cmd === 'wallet_incoming') {
        if (balanceRig.deferIncoming) {
          balanceRig.deferIncoming = false;
          return new Promise(resolve => { balanceRig.incomingReady = resolve; });
        }
        return balanceRig.incoming;
      }
      throw new Error('offline');
    } }, event: { listen: async () => () => {} } };
  });
  await page.goto(origin + '/');
  const good = { usdm: 3, atomic: 300000000, final_atomic: 300000000, verdict: 'verified',
    balance_verified: true, pending_atomic: 0, pending_change_atomic: 0, settling_atomic: 0,
    confirming_atomic: 0, pending_usdm: 0, pending_change_usdm: 0, settling_usdm: 0,
    assets: {}, assets_atomic: {}, scanned_notes: 1 };
  const read = () => page.evaluate(() => ({
    balance: document.querySelector('#homeBalance').textContent,
    total: document.querySelector('#homeTotal').textContent,
    detail: document.querySelector('#homeBalanceSub').textContent,
    final: document.querySelector('#homeBalanceSub .bal-final')?.textContent,
    pay: document.querySelector('#dcBal').textContent,
    pending: !!document.querySelector('#homeBalanceSub .bal-pending')
  }));
  const paint = async reply => {
    await page.evaluate(async r => { balanceRig.current = r; await renderBalance(); },reply);
    return read();
  };
  assert.match((await paint(good)).detail, /\blive\b/);
  const incoming = {atomic:'9007199254741000', usdm_atomic:'9007199254740993',
    usdm:Number('9007199254740993') / 1e8, locked_bp:9876};
  const receive = async reply => {
    await page.evaluate(r => { balanceRig.incoming = r; },reply);
    await paint(good);
    return page.evaluate(() => document.getElementById('homeArriving')?.textContent ?? '');
  };
  assert.equal(await receive(incoming),' · 90,071,992.54740993 USDm arriving, not spendable yet (98% locked)');
  const during = await read();
  assert.equal(during.balance,'3.00');
  assert.equal(during.pay,'3.00');
  assert.equal(during.final,'3.00 USDm final');
  assert.equal(await receive({...incoming,usdm_atomic:'1',usdm:1e-8,locked_bp:10000}),
    ' · 0.00000001 USDm arriving, not spendable yet (100% locked)');
  for (const patch of [{usdm_atomic:null},{usdm_atomic:'0',usdm:0},{usdm_atomic:'01'},{usdm_atomic:1},
    {atomic:'1'},{locked_bp:10001},{locked_bp:1.5},{status:'REFUSED'},{queued:true},
    {usdm_atomic:String(1n<<128n),atomic:String(1n<<128n)}]) {
    assert.equal(await receive({...incoming,...patch}),'',JSON.stringify(patch));
  }
  await page.evaluate(() => { balanceRig.deferIncoming = true; });
  await paint(good);
  await page.waitForFunction(() => !!balanceRig.incomingReady,null,{timeout:1500});
  await receive(null);
  await page.evaluate(r => balanceRig.incomingReady(r),incoming);
  assert.equal(await page.locator('#homeArriving').count(),0);
  const large=Number.MAX_SAFE_INTEGER;
  const exact=await paint({...good,atomic:large,final_atomic:large,usdm:large/1e8});
  assert.equal(exact.balance,'90,071,992.54740991','Home must preserve the final base unit');
  assert.equal(exact.pay,exact.balance);
  assert.equal(exact.final,exact.balance+' USDm final');
  const adjacent=await paint({...good,atomic:large-1,final_atomic:large-1,usdm:(large-1)/1e8,
    pending_change_atomic:1,pending_change_usdm:1e-8});
  assert.equal(adjacent.balance,exact.balance);
  assert.equal(adjacent.pay,'90,071,992.5474099');
  assert.equal(adjacent.final,adjacent.pay+' USDm final');
  assert.ok(adjacent.pending);
  const simultaneous=await paint({...good,settling_atomic:1,settling_usdm:1e-8,final_atomic:good.atomic-1,
    pending_atomic:2,pending_usdm:2e-8,confirming_atomic:2});
  assert.equal(simultaneous.final,'2.99999999 USDm final');
  assert.match(simultaneous.detail,/0\.00000001 still settling/);
  assert.match(simultaneous.detail,/0\.00000002 pending/);
  assert.doesNotMatch(simultaneous.detail,/\blive\b/);
  for (const patch of [{ balance_verified:false, verdict:'degraded' }, { verdict:'degraded' },
      { status:'REFUSED' }, { ok:false }, { error:'unavailable' }, { reason:'failed' },
      { queued:true }, { queued:null }, { verdict_reason:'incomplete' },
      { balance_verified:null }, { final_atomic:null }, { final_atomic:good.atomic - 1 },
      { atomic:0 }, { pending_atomic:1 }, { confirming_atomic:1 }, { settling_atomic:1 },
      { pending_change_atomic:1 }, { atomic:1.5 }, { usdm:0 }]) {
    const b = await paint({ ...good, ...patch });
    assert.doesNotMatch(b.detail,/\blive\b/, 'uncertain read marked live for ' + Object.keys(patch));
    assert.equal(b.balance,'—');
    assert.equal(b.final,undefined);
    assert.equal(b.total,'$—');
  }
  const waiting = await paint({ ...good, settling_atomic:1, final_atomic:good.atomic-1, settling_usdm:1e-8 });
  assert.ok(waiting.pending);
  assert.doesNotMatch(waiting.detail,/\blive\b/);
  const change = await paint({ ...good, pending_change_atomic:50000000, pending_change_usdm:0.5 });
  assert.ok(change.pending);
  assert.match(change.balance,/3[.,]50/);
  assert.equal((await paint(null)).total,'$—');
  await page.evaluate(() => { balanceRig.next = true; window.previousRead = renderBalance(); });
  await page.waitForFunction(() => !!balanceRig.delayed);
  await paint({ ...good, verdict:'degraded', balance_verified:false });
  await page.evaluate(async old => { balanceRig.delayed(old); await previousRead; },good);
  assert.equal((await read()).balance,'—', 'a late response cannot resurrect a stale balance');
  const restored = await paint(good);
  assert.match(restored.detail,/\blive\b/);
  assert.equal(restored.pending,false);
  assert.match(restored.balance,/3[.,]00/);
  const card = reply => page.evaluate(async r => {
    balanceRig.current = r;
    await loadSend();
    return document.querySelector('#dcBal').textContent;
  }, reply);
  assert.equal(await card({ ...good, verdict:'degraded' }), '—');
  assert.equal(await card({ ...good, status:'REFUSED' }), '—');
  assert.equal(await card({ ...good, queued:true }), '—');
  assert.match(await card({ ...good, usdm:3.00000001, atomic:300000001, final_atomic:300000001 }), /3[.,]00000001/);
  await paint(null);
  assert.equal(await page.textContent('#dcBal'), '—');
  // A temporary zero during editing must not leave Pay disabled after the
  // wallet independently refreshes. The user has not changed the amount.
  await page.evaluate(async empty => {
    balanceRig.current = empty;
    document.querySelector('#sendAmount').value = '2';
    await gateSendOnSpendable();
  }, { ...good, usdm:0, atomic:0, final_atomic:0 });
  const disabled = () => page.isDisabled('#btnSend');
  assert.ok(await disabled(), 'an uncovered payment cannot be submitted');
  await paint(good);
  assert.equal(await disabled(), false, 'a fresh verified balance must restore Pay without retyping');
  await paint({ ...good, balance_verified:false });
  assert.ok(await disabled(), 'an unanswered balance cannot approve a payment');
  await paint(good);
  assert.equal(await disabled(), false);
  assert.equal(await page.inputValue('#sendAmount'), '2');
  await page.evaluate(() => { balanceRig.next = true; window.slowGate = gateSendOnSpendable(); });
  await page.waitForFunction(() => !!balanceRig.delayed && !balanceRig.next);
  await paint(null);
  await page.evaluate(async old => { balanceRig.delayed(old); await slowGate; }, good);
  assert.ok(await disabled(), 'stale funds must not override the newer failed read');
  await page.evaluate(() => {
    const btn = document.querySelector('#btnSend');
    btn.dataset.busy = '1';
    document.querySelector('#sendStatus').textContent = 'In progress';
  });
  await paint(good);
  assert.ok(await disabled(), 'a refresh cannot enable a second send');
  assert.equal(await page.textContent('#sendStatus'), 'In progress');
  await page.evaluate(() => { delete document.querySelector('#btnSend').dataset.busy; });
  await paint(good);
  assert.equal(await disabled(), false);
  assert.equal(await page.textContent('#sendStatus'), 'In progress');
  // Drive the actual button. Only the core replies are synthetic.
  const degraded = { ...good, balance_verified:false, verdict:'degraded' };
  await page.evaluate(async r => {
    balanceRig.current = r;
    state.view = 'send';
    document.querySelector('#sendTo').value = 'synthetic-recipient';
    await loadSend();
  }, good);
  const press = async replies => {
    await paint(good);
    await page.evaluate(queue => {
      balanceRig.queue = queue;
      balanceRig.requests = 0;
      const btn = document.querySelector('#btnSend');
      btn.click();
      btn.click();
    }, replies);
  };
  const finish = async () => {
    await page.waitForFunction(() => document.querySelector('[role=dialog]') ||
      !document.querySelector('#btnSend').dataset.busy, null, { timeout: 3000 });
    return page.locator('[role=dialog]').count();
  };
  await press([degraded, good]);
  assert.equal(await finish(), 1, 'one press must reach review after a verified recovery');
  assert.equal(await page.evaluate(() => balanceRig.requests), 2);
  assert.match(await page.textContent('#confirmCostTitle'), /Send \$2/);
  await page.click('[data-confirm=no]');
  await page.waitForFunction(() => !document.querySelector('#btnSend').dataset.busy);
  for (const reply of [{ ...good, final_atomic: 1 }, { ...good, usdm: 0, atomic: 0, final_atomic: 0 },
      { ...good, ok:false }, { ...good, queued:true }, { ...good, status:'REFUSED' }, { ...good, verdict_reason:'incomplete' }]) {
    await press([reply, good]);
    assert.equal(await finish(), 0);
    assert.equal(await page.evaluate(() => balanceRig.requests), 1, 'no retry on invalid or insufficient funds');
  }
  await press(Array(8).fill(degraded));
  assert.equal(await finish(), 0);
  assert.ok(await page.evaluate(() => balanceRig.requests > 1 && balanceRig.requests <= 4));
  await page.evaluate(() => { balanceRig.delayed = null; });
  await press(['delay']);
  await page.waitForFunction(() => !!balanceRig.delayed);
  assert.equal(await finish(), 0, 'a missing balance must expire');
  await page.evaluate(async r => { balanceRig.delayed(r); await renderUsdBalance(); }, good);
  assert.equal(await page.locator('[role=dialog]').count(), 0, 'a late success cannot open review');
  await press([good]);
  assert.equal(await finish(), 1);
  await page.evaluate(() => {
    const approval = document.querySelector('[data-confirm=yes]');
    resetWalletSessionState();
    if (document.querySelector('.confirm-dialog')) throw Error('The previous wallet review is still visible');
    approval.click();
  });
  await page.waitForFunction(() => !document.querySelector('#btnSend').dataset.busy);
  assert.equal(await page.evaluate(() => balanceRig.sends), 0, 'the old wallet cannot approve for the new one');
  for (const change of ['amount','recipient','asset','session','navigate','newer']) {
    await page.evaluate(() => {
      state.view = 'send';
      document.querySelector('#sendAmount').value = '2';
      document.querySelector('#sendTo').value = 'synthetic-recipient';
      document.querySelector('#sendAsset').value = 'USDM';
      balanceRig.delayed = null;
    });
    await press([degraded, 'delay']);
    await page.waitForFunction(() => !!balanceRig.delayed, null, { timeout: 2500 });
    await page.evaluate(async ({ change, good }) => {
      if (change === 'amount') document.querySelector('#sendAmount').value = '1';
      if (change === 'recipient') document.querySelector('#sendTo').value = 'different';
      if (change === 'asset') document.querySelector('#sendAsset').value = 'SAT';
      if (change === 'session') {
        resetWalletSessionState();
        balanceRig.current = null;
        if (document.querySelector('#dcBal').textContent !== '—' ||
            document.querySelector('#sendAmount').value || document.querySelector('#sendTo').value)
          throw new Error('wallet switch kept another wallet’s balance or payment details');
      }
      if (change === 'navigate') switchView('wallet');
      if (change === 'newer') { balanceRig.current = null; await renderUsdBalance(); }
      if (change === 'session') {
        balanceRig.staleCard = false;
        const card = document.querySelector('#dcBal');
        new MutationObserver(() => { if (card.textContent !== '—') balanceRig.staleCard = true; })
          .observe(card, { childList: true });
      }
      balanceRig.delayed(good);
    }, { change, good });
    assert.equal(await finish(), 0, 'ignore superseded approval request after ' + change);
    if (change === 'session') assert.equal(await page.evaluate(() => balanceRig.staleCard), false,
      'an old wallet cannot repaint its balance after a session switch');
  }
  assert.equal(await page.evaluate(() => balanceRig.sends), 0, 'a balance read cannot authorize a send');
  console.log('Home distinguishes missing, delayed, settling, pending change and verified balance replies.');
} finally {
  await browser.close();
}
