// Offline browser pin for the live driver's handoff to simulated Bitcoin. No network or wallet credentials.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { borrowDeposit } from './borrow_deposit.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.resolve(process.argv[2] || path.join(here, '..', 'dist'));
let pw = process.env.UI_PIN_PLAYWRIGHT;
for (let d = here; !pw && d !== path.dirname(d); d = path.dirname(d)) {
  const module = path.join(d, 'monerousd-ide/node_modules/playwright-core');
  if (fs.existsSync(module)) pw = module;
}
assert.ok(pw, 'Set UI_PIN_PLAYWRIGHT or install the IDE dependencies');
const browser = await createRequire(import.meta.url)(pw).chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  const origin = 'http://tauri.localhost';
  await page.route('**/*', route => {
    const u = new URL(route.request().url());
    const file = path.resolve(dist, u.pathname === '/' ? 'index.html' : '.' + u.pathname);
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  await page.addInitScript(() => {
    window.__TAURI__ = { core: { invoke: async () => { throw new Error('offline'); } }, event: { listen: async () => () => {} } };
  });
  await page.goto(origin + '/');
  await page.evaluate(() => { showScreen('screen-home'); switchView('borrow'); });
  await page.waitForSelector('#borrowDeposit', { state: 'attached' });
  const address = 'test-only-' + 'x'.repeat(54);
  const render = (label, target = address) => page.evaluate(([text, addr]) => {
    document.getElementById('borrowDeposit').innerHTML = depositBlockHtml(text, addr, 'test');
  }, [label, target]);
  const label = 'Send 0.00000017 BTC to';
  await render(label);
  await page.waitForSelector('#borrowDeposit .addr-box', { state: 'visible', timeout: 5000 });
  const snapshot = await page.waitForFunction(borrowDeposit, null, { timeout: 5000 });
  assert.deepEqual(await snapshot.jsonValue(), { btc_address: address, btc: 0.00000017 });
  await page.locator('#borrowDeposit [data-dep-copy]').evaluate(el => { el.dataset.depCopy = 'wrong'; });
  assert.equal(await page.evaluate(borrowDeposit), null);
  await render(label);
  await page.locator('#borrowDeposit .addr-box').evaluate(el => { el.hidden = true; el.style.display = 'none'; });
  assert.equal(await page.evaluate(borrowDeposit), null);
  for (const bad of ['Send 0.00000000 BTC to', 'Send 0.000000001 BTC to', 'Send 1.00000000 SAT to', 'Send 1.0.1 BTC to']) {
    await render(bad);
    assert.equal(await page.evaluate(borrowDeposit), null);
  }
  await render(label, '');
  assert.equal(await page.evaluate(borrowDeposit), null);
  console.log('Borrow deposit card passed. Address, amount, visible copy target and invalid instructions checked.');
} finally {
  await browser.close();
}
