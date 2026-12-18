// ⭐ SHARED-BROWSER (lane speed5-tests, 2026-12-11): ONE headless Chromium for every UI quick proof of a run. Playwright's own
// launchServer: it prints its endpoint as one JSON line, and each driver (driver.mjs, UI_PIN_BROWSER_WS) connects and works only in
// its own contexts. It lives only while the run that started it does: it exits when its stdin closes or its parent is gone.
// Env: UI_PIN_PLAYWRIGHT (a playwright-core dir, as driver.mjs reads it).
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.UI_PIN_PLAYWRIGHT);
const server = await chromium.launchServer({ headless: true });
process.stdout.write(JSON.stringify({ ws: server.wsEndpoint() }) + '\n');
const stop = async () => {
  try { await server.close(); } catch (_) {}
  process.exit(0);
};
process.stdin.on('end', stop);
process.stdin.on('close', stop);
process.stdin.resume();
setInterval(() => { if (process.ppid === 1) stop(); }, 500).unref();
