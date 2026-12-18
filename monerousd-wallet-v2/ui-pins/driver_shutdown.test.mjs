// Test the driver's actual stdout protocol with an in-flight Playwright clock operation.
// This synthetic browser never connects to a wallet, a node, or the network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const dir = fileURLToPath(new URL('.', import.meta.url));

async function finish(mode) {
  const tmp = await mkdtemp(join(tmpdir(), 'wallet-clock-'));
  const clock = join(tmp, 'clock');
  const module = join(tmp, 'playwright.cjs');
  try {
    await writeFile(clock, Buffer.alloc(8));
    await writeFile(module, `
      const fs = require('node:fs');
      let started, release;
      const running = new Promise(resolve => { started = resolve });
      const blocked = new Promise(resolve => { release = resolve });
      const ctx = {
        setDefaultTimeout() {},
        clock: {
          install: async () => {},
          pauseAt: async () => fs.writeFileSync(process.env.MONEROUSD_SIM_CLOCK_FILE, Buffer.alloc(8, 1)),
          runFor: async () => { started(); await blocked }
        },
        route: async () => { await running; throw Error('simulated flow failure') }
      };
      exports.chromium = { launch: async () => ({
        newContext: async () => ctx,
        close: async () => { release(); if (process.env.MODE === 'refuse') throw Error('close failed') }
      }) };
    `);
    const child = spawn(process.execPath, [join(dir, 'driver.mjs')], {
      env: { ...process.env, UI_PIN_FLOW: 'live_receive_final', UI_PIN_DIST: join(dir, '../dist'),
        UI_PIN_BROWSER_WS: '', UI_PIN_PLAYWRIGHT: module, MONEROUSD_SIM_CLOCK_FILE: clock, MODE: mode },
      stdio: ['pipe', 'pipe', 'inherit'], timeout: 3500
    });
    let data = '';
    child.stdout.setEncoding('utf8').on('data', chunk => { data += chunk });
    const [code, signal] = await once(child, 'close');
    assert.equal(signal, null, 'driver did not finish with the clock in flight');
    assert.equal(code, 0);
    const lines = data.trim().split('\n').map(line => JSON.parse(line));
    assert.equal(lines.filter(line => line.t === 'result').length, 1);
    const report = lines.at(-1);
    assert.equal(report.t, 'result');
    assert.equal(report.ok, false);
    assert.ok(report.steps.some(s => !s.ok && s.detail === 'simulated flow failure'));
    assert.equal(report.steps.some(s => s.name === 'driver cleanup completed' && !s.ok), mode === 'refuse');
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
}

test('an in-flight browser clock cannot swallow the final wallet result', () => finish('normal'));
test('a failed browser close stays a failed result', () => finish('refuse'));
