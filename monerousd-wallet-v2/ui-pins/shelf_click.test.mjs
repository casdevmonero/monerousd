// ⛔ SHUT-SHELF PIN (lane eco, 2026-12-07). The driver's own coin-button wrapper (driver.mjs, extracted by its text, never a copy)
// clicks a coin's Receive on the shipped page (dist/, served as the harness serves it, in the harness's own headless Chromium) while
// that coin sits in the SHUT "Add a coin" list. The click must reach the button: the wrapper taps the list's arrow first, as a person
// does. MEASURED why (lap 13c 07:19, ui-live-native-swaps): the wrapper read the clipped button as visible (`page.isVisible`), never
// tapped the arrow, and the click waited out 15 s while the arrow and the card took it; no shelf flow had passed since 12-02.
// Run: node ui-pins/shelf_click.test.mjs [driver.mjs] [dist]   (exit 0 = the click reached the button, 1 = it did not, 2 = no test)
// Env: UI_PIN_PLAYWRIGHT (a playwright-core dir), else the nearest monerousd-ide/node_modules/playwright-core above this file.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const driverPath = path.resolve(process.argv[2] || path.join(here, 'driver.mjs'));
const DIST = path.resolve(process.argv[3] || path.join(here, '..', 'dist'));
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

// the wrapper's text in the driver: from `const COIN_BUTTON` to the end of the `page.click = …` assignment
const drv = fs.readFileSync(driverPath, 'utf8');
const a = drv.indexOf('  const COIN_BUTTON = ');
const endMark = '    return rawClick(sel, opts);\n  };\n';
const b = drv.indexOf(endMark, a);
if (a < 0 || b < 0) { console.log('NO TEST: the coin-button wrapper is not where this pin reads it in ' + driverPath); process.exit(2); }
const wrap = new Function('page', drv.slice(a, b + endMark.length));

const ORIGIN = 'http://tauri.localhost';
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png',
  '.json': 'application/json', '.woff2': 'font/woff2', '.ico': 'image/x-icon' };
const browser = await chromium.launch({ headless: true });
let code = 1;
try {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
  await ctx.route('**/*', async (route) => {
    const u = new URL(route.request().url());
    if (u.origin !== ORIGIN) return route.abort();
    const file = path.join(DIST, path.normalize(decodeURIComponent(u.pathname === '/' ? '/index.html' : u.pathname)));
    if (!file.startsWith(DIST + path.sep)) return route.abort();
    try { return route.fulfill({ status: 200, body: fs.readFileSync(file), contentType: MIME[path.extname(file)] || 'application/octet-stream' }); }
    catch (_) { return route.fulfill({ status: 404, body: '' }); }
  });
  // the wallet core answers nothing: every coin holds nothing, so every coin sits in the shut list
  await ctx.addInitScript(() => {
    window.__TAURI__ = { core: { invoke: () => new Promise(() => {}) }, event: { listen: () => Promise.resolve(() => {}) } };
  });
  const page = await ctx.newPage();
  await page.goto(ORIGIN + '/');
  await page.waitForSelector('#btnBtcReceive', { state: 'attached', timeout: 15000 });
  // the home screen, by the page's own `showScreen` (what it calls once a wallet is open); its wallet view is the default view
  await page.evaluate(() => showScreen('screen-home'));
  await page.waitForTimeout(600); // the screen's own fade (.view and .screen transitions) ends before the shelf is read
  const before = await page.evaluate(() => {
    const b = document.getElementById('btnBtcReceive'), m = document.getElementById('coinsMore');
    b.addEventListener('click', () => { window.__hit = true; });
    return { inList: !!b.closest('#coinsMoreInner'), shut: m && !m.hidden && m.getAttribute('aria-expanded') !== 'true', card: !!(document.getElementById('coinHoldingsCard') || {}).offsetParent };
  });
  if (!before.inList || !before.shut || !before.card) {
    console.log('NO TEST: the page did not start with Bitcoin in the shut list on a shown card ' + JSON.stringify(before));
    code = 2;
  } else {
    wrap(page);
    const err = await page.click('#btnBtcReceive', { timeout: 6000 }).then(() => '', (e) => String(e.message || e).split('\n')[0]);
    const hit = await page.evaluate(() => window.__hit === true);
    console.log((hit ? 'PASS' : 'FAIL') + ': the click on Bitcoin\'s Receive in the shut list ' + (hit ? 'reached the button' : 'never reached it: ' + err) + ' (' + path.relative(process.cwd(), driverPath) + ')');
    code = hit ? 0 : 1;
  }
} finally {
  await browser.close();
}
process.exit(code);
