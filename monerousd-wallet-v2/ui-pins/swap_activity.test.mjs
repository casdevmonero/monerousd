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
  await page.goto(origin + '/');
  const rows = await page.evaluate(() => {
    const show = it => {
      const box = document.createElement('div');
      box.innerHTML = activityRowHtml(it);
      return [box.textContent, !!box.querySelector('.activity-amt.pending')];
    };
    const swap = {kind:'coin_swap',from_asset:'COIN1',to_asset:'COIN2',swap_status:'minted',
      intermediate_atomic:'125000000',intermediate_final:true,status:'pending'};
    const sent = {kind:'sent',direction:'out',status:'confirmed',amount_atomic:'100000000',unit:'SAT'};
    const token = 'bb'.repeat(24), nft = 'cc'.repeat(24);
    _assetCards = {[token]:{kind:'token',symbol:'LOCAL'},[nft]:{kind:'nft',symbol:'ART',name:'Test piece'}};
    return [show(swap),show({...swap,intermediate_final:false}),show(sent),
      show({...sent,unit:'aabbccdd',asset_tag_hex:'aa'.repeat(24),amount_atomic:'9007199254740993'}),
      show({...sent,unit:token.slice(0,8),asset_tag_hex:token,amount_atomic:'9007199254740993'}),
      show({...sent,unit:nft.slice(0,8),asset_tag_hex:nft,amount_atomic:'1'})];
  });
  for (const [text, pending] of rows.slice(0,2)) {
    assert.ok(pending && text.includes('COIN1 → COIN2') && text.includes('Payout unverified'));
    assert.doesNotMatch(text,/Received|credit final/);
  }
  assert.match(rows[0][0],/Intermediate credit 1\.25 USDm/);
  assert.match(rows[1][0],/Intermediate credit unverified/);
  assert.match(rows[2][0],/SAT/);
  assert.match(rows[3][0],/9007199254740993 atomic units/);
  assert.match(rows[4][0],/90071992\.54740993 LOCAL/);
  assert.match(rows[5][0],/the NFT ART "Test piece"/);
  for (const [text] of rows.slice(2)) assert.doesNotMatch(text,/USDm/);
  const render = (stage, status) => page.evaluate(([swap_status, status]) => {
    const box = document.createElement('div');
    box.innerHTML = activityRowHtml({ kind: 'swap', swap_id: 'local', asset: 'BTC',
      swap_status, status, amount_atomic: '100000001', usdm: 1 });
    return [box.querySelector('.activity-meta').textContent, box.querySelector('.activity-amt').textContent,
      !!box.querySelector('.activity-amt.pending')];
  }, [stage, status]);
  for (const status of ['pending', null, 'failed']) {
    const [label, amount, pending] = await render('minted', status);
    assert.ok(pending, 'the saved mint stage alone is not a final credit');
    assert.match(label, /credit unverified/i);
    assert.match(amount, /00000001 USDm/);
  }
  const [label,, pending] = await render('minted', 'confirmed');
  assert.equal(pending, false);
  assert.match(label, /credit final/i);
  for (const status of ['pending', 'confirmed']) {
    const [text,, waiting] = await render('redeemed', status);
    assert.ok(waiting, 'a burn cannot prove a foreign payout');
    assert.match(text, /payout unverified/i);
  }
  console.log('Swap activity distinguishes a verified credit, an unverified mint and an unverified payout.');
  const card = patch => page.evaluate(patch => {
    renderSwapCard({swap_id:'local', asset:'BTC', status:'minted', usdm_out:1.00000001,
      pay_usd:2, mint_height:20, credit_atomic:'100000001', ...patch});
    const box = document.getElementById('buyRows');
    return { text: box.textContent, redeem: !!box.querySelector('#btnRedeemSwap'),
      complete: box.querySelectorAll('.swap-step.done').length === 4 };
  }, patch);
  for (const patch of [{}, {credit_final:false}, {credit_final:'true'},
    {credit_final:true,credit_atomic:'100000002'}, {credit_final:true,mint_height:0},
    {credit_final:true,coin_atomic:5}]) {
    const row = await card(patch);
    assert.ok(!row.complete && !row.redeem && !row.text.includes('✓ Minted'), 'only the exact final cash receipt can finish Buy');
  }
  const final = await card({credit_final:true});
  assert.ok(final.complete && final.redeem && final.text.includes('✓ Minted') && final.text.includes('1.00000001 USDm'));
  const changed = await card({credit_final:false});
  assert.ok(!changed.complete && !changed.redeem && changed.text.includes('credit unverified'));
  assert.match((await card({status:'redeemed'})).text, /payout unverified/i);
  console.log('Buy waits for its exact final credit and removes stale confirmation when evidence changes.');
} finally {
  await browser.close();
}
