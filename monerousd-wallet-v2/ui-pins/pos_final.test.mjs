// Isolated merchant UI. Never creates a real charge or sends money.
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
  await page.clock.install({time:new Date('2026-01-01T00:00:00Z')});
  await page.clock.pauseAt(new Date('2026-01-01T00:00:02Z'));
  await page.route('**/*', route => {
    const u = new URL(route.request().url());
    const file = path.resolve(dist, u.pathname === '/' ? 'index.html' : '.' + u.pathname);
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  await page.addInitScript(() => {
    const rig = window.posRig = { charges: 0, guesses: 0, watches: [] };
    window.__TAURI__ = { core: { invoke: async (cmd, args) => {
      if (cmd === 'wallet_pos_charge') {
        const id = (++rig.charges).toString(16).padStart(32, '0');
        return { charge_id: id, nonce: id, amount_usdm: 2.5, amount_atomic: 250000000,
          expiry_ms: Date.now() + 120000, address: 'synthetic-merchant', since_height: 1 };
      }
      if (cmd === 'wallet_await_payment') {
        rig.guesses++;
        return { paid: true, final: true, usdm: 2.5, height: 4 };
      }
      if (cmd === 'wallet_await_charge') return new Promise(resolve => rig.watches.push({ args, resolve }));
      throw new Error('offline');
    } }, event: { listen: async () => () => {} } };
  });
  await page.goto(origin + '/');
  const request = () => page.evaluate(async () => {
    document.getElementById('reqAmount').value = '2.50';
    await doRequest();
  });
  const poll = async () => {
    await page.clock.fastForward(1001);
    assert.equal(await page.evaluate(() => posRig.watches.length),1,'only one watch for the current sale');
  };
  const resolve = async payload => page.evaluate(payload => {
    const w = posRig.watches.shift();
    w.resolve(payload);
    return w.args;
  }, payload);
  const settled = { paid: true, final: true, authorized: false, amount_atomic: 250000000, received_atomic: 250000000 };
  const paid = async () => /✓ Paid/.test(await page.textContent('#posStatus'));
  await request();
  await poll();
  const first = await resolve({ paid: false });
  assert.equal(await paid(), false, 'an unrelated receipt for the same price cannot settle a signed charge');
  assert.equal(await page.evaluate(() => posRig.guesses), 0);
  await poll();
  await request();
  await resolve(settled);
  assert.equal(await paid(), false, 'a late reply from the first charge must not settle the second');
  for (const partial of [{ received_atomic: 249999999 }, { amount_atomic: 240000000 }, { final: false },
    { authorized: true }, { final: 'true' }, { paid: false }]) {
    await poll();
    const next = await resolve({ ...settled, ...partial });
    assert.notEqual(next.nonceHex, first.nonceHex);
    assert.equal(next.amountAtomic, 250000000);
    assert.equal(await paid(), false, 'a mismatched or unsettled charge stays open');
  }
  await poll();
  await resolve(settled);
  await page.waitForFunction(() => /✓ Paid.*final/.test(document.getElementById('posStatus').textContent), null, { timeout: 2000 });
  await request();
  await poll();
  await page.evaluate(()=>resetWalletSessionState());
  await resolve(settled);
  assert.equal(await paid(),false,'a wallet change invalidates pending terminal replies');
  assert.equal(await page.textContent('#posFeeAmount'),'');
  console.log('Only the current, exact, final signed charge reached Paid. Equal price, stale, partial and provisional replies were refused.');
} finally {
  await browser.close();
}
