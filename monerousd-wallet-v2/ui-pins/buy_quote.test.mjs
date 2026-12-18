// The shipped Buy page, with delayed local wallet responses. No network or funds.
import assert from 'node:assert/strict';
import { depositReviewMatches } from './settlement.mjs';
import { installDialogObserver } from './dialogs.mjs';
import * as settlement from './settlement.mjs';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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
  await page.addInitScript(installDialogObserver);
  await page.addInitScript(() => {
    const requests = window.requests = { prices: [], submitted: [], approvals: [], bps: 20000 };
    window.__TAURI__ = { core: { invoke: async (cmd, args) => {
      if (cmd === 'wallet_buy_swap') {
        const review=window.__uiPinTakeReview(cmd,args);
        requests.approvals.push({reviewId:args.reviewId,hasDialog:!!review,hasWarning:review?.warning.trim().length>20,
          exact:review?.text.includes('0.00102 BTC') && /\$\s?\d/.test(review.text)});
      }
      if (cmd === 'wallet_asset_price' && args.mintUsdm === undefined) {
        return new Promise(resolve => requests.prices.push({ asset: args.asset, resolve }));
      }
      if (cmd === 'wallet_governance') return { mint_ratio_bps: requests.bps };
      if (cmd === 'wallet_auto_opsec') return { on: false };
      if (cmd === 'wallet_balance' && requests.balance) return structuredClone(requests.balance);
      if (cmd === 'wallet_bridge_coins') return {coins:[{sym:'BTC',name:'Bitcoin',decimals:8,usdm:true,usdm_cashout:true,usdm_destination:'vault',deposit_opsec:'entry_mix'},
        {sym:'XMR',name:'Monero',decimals:12,usdm:true,usdm_cashout:true,usdm_destination:'subaddress',deposit_opsec:'own_chain_shielded'}]};
      if (cmd === 'wallet_asset_price' && args.mintUsdm !== undefined) {
        requests.depositReads=(requests.depositReads||0)+1;
        const xmr=args.asset==='XMR';
        const atomic=xmr?'200000000001':'102000';
        const mint=String(Math.round(args.mintUsdm*1e8));
        const review={asset:args.asset,deposit_atomic:Number(atomic),
          deposit_quote:{asset:args.asset,atomic,decimals:xmr?12:8},
          cash_bps:10,backing_bps:20000,mint_atomic:mint,
          fee_atomic:String(BigInt(mint)/1000n),sweep_atomic:xmr?'0':'2000',review_id:'c'.repeat(64)};
        return {...review,...requests.change};
      }
      if (cmd === 'wallet_coin_swap' && args.reviewId == null) {
        requests.preview = args;
        return {asset:'BTC', to:'XMR', payout_to:args.payoutTo, private:false, backing_bps:20000,
          decimals:12, mint_atomic:'2000000000', incoming_atomic:'2000000', outgoing_atomic:'1900000',
          network_atomic:'200000', burn_atomic:'1000000000', gross_atomic:'50000000000', pieces:1,
          retained_atomic:requests.wrongChange?'995899999':'995900000', review_id:'a'.repeat(64),
          deposit_quote:{asset:'BTC',atomic:'100320',decimals:8}, deposit_atomic:100320};
      }
      if (cmd === 'wallet_buy_swap' || cmd === 'wallet_coin_swap' || cmd === 'wallet_mix_start') {
        requests.submitted.push({cmd, args});
        if(cmd==='wallet_buy_swap' && requests.order) return {
          swap_id:'local-order',review_id:'c'.repeat(64),asset:'BTC',usdm_out:20,pay_usd:40,backing_pct:200,
          status:'awaiting_deposit',reserve_ready:true,deposit_address:'synthetic-address',
          deposit_atomic:102000,deposit_quote:{asset:'BTC',atomic:'102000',decimals:8},...requests.order};
        throw new Error('stop after observing the local request');
      }
      if (cmd === 'wallet_mix_quote') return { usdm: requests.unpriced ? 0 : 20, deposits: 1, bitcoin_fees_btc: 0.00001, left_in_vault_btc: 0, minutes: 5 };
      throw new Error('offline');
    } }, event: { listen: async () => () => {} } };
  });
  await page.goto(origin + '/');
  await page.evaluate(() => {
    showScreen('screen-home');
    state.autoOpsec = false;
    switchView('buy');
  });
  await page.waitForSelector('#buyForm:not(.hidden)', { timeout: 5000 });
  const request = (amount) => page.evaluate(value => {
    document.getElementById('buyAmount').value = value;
    document.getElementById('buyAmount').dispatchEvent(new Event('input'));
    document.getElementById('btnBuyQuote').click();
    document.getElementById('btnBuyQuote').click();
  }, amount);
  const finish = async (price, asset = 'BTC') => page.evaluate(async ([usd, asset]) => {
    const pending = requests.prices.splice(0);
    for (const q of pending) q.resolve({asset, usd, epoch: 42});
    await new Promise(r => setTimeout(r, 0));
  }, [price, asset]);
  const dialogs = page.locator('[role="dialog"]');
  await request('40');
  assert.equal(await page.evaluate(() => requests.prices.length), 1, 'one price request per active coin');
  await finish(40000);
  assert.equal(await dialogs.count(), 1, 'double click must not create a second confirmation');
  assert.deepEqual(await page.evaluate(()=>requests.approvals),[],'reviewing a deposit must not invoke the order command');
  const text = await dialogs.innerText();
  assert.ok(text.includes('0.00102 BTC') && text.includes('0.00002 BTC') && text.includes('$40.80'),text);
  assert.ok(depositReviewMatches(text,'0.00102','BTC'),text);
  assert.ok(!depositReviewMatches(text,'0.00102001','BTC'));
  assert.ok(!depositReviewMatches(text.replace('$0.02','$0.02000001'),'0.00102','BTC'));
  assert.ok(!depositReviewMatches(text.replace('0.00002 BTC','0.00102 BTC'),'0.00102','BTC'));
  assert.match(text, /20 USDm/);
  assert.match(text, /200%/);
  assert.match(text, /Auto-OPSEC is off/);
  assert.match(await page.innerText('#buyReceiveCalc'), /20 USDm/);
  await page.evaluate(() => { document.getElementById('buyAmount').value = '80'; });
  await page.click('[data-confirm=yes]');
  assert.equal(await page.evaluate(() => requests.submitted.length), 0, 'changed amount cannot submit');
  assert.deepEqual(await page.evaluate(()=>requests.approvals),[],'a changed amount must not consume approval');
  await request('40');await finish(40000);await page.click('[data-confirm=no]');
  assert.deepEqual(await page.evaluate(()=>requests.approvals),[],'a cancelled deposit must never reach the order command');
  for(const patch of [{fee_atomic:'1999999'},{mint_atomic:'1999999999'},{queued:true},{status:'ERROR'},
    {sweep_atomic:'102000'},{deposit_atomic:102001},{backing_bps:15000},{review_id:'0'.repeat(64)}]){
    await page.evaluate(p=>{requests.change=p;},patch);
    await request('40');await finish(40000);
    assert.equal(await dialogs.count(),0,JSON.stringify(patch));
  }
  await page.evaluate(()=>{requests.change={};state.buyAsset='XMR';});
  await request('40.00001998');await finish(200,'XMR');
  const precise=await dialogs.innerText();
  assert.ok(depositReviewMatches(precise,'0.200000000001','XMR'),precise);
  assert.ok(!depositReviewMatches(precise,'0.2','XMR'));
  assert.ok(precise.includes('0.200000000001 XMR') && precise.includes('20.00000999 USDm') &&
    precise.includes('$0.02') && !precise.includes('$0.02000001'),precise);
  await page.evaluate(()=>{_paymentRevision++;});
  await page.click('[data-confirm=yes]');
  assert.equal(await page.evaluate(()=>requests.submitted.length),0,'wallet changed while reviewing');
  await page.evaluate(()=>{state.buyAsset='BTC';});
  await request('40');
  await page.evaluate(() => { document.getElementById('buyAmount').value = '60'; });
  await finish(40000);
  assert.equal(await dialogs.count(), 0, 'a late price cannot authorize a different amount');
  for (const [price, ticker, bps] of [[0,'BTC',20000], [Infinity,'BTC',20000], [40000,'XMR',20000], [40000,'BTC',0]]) {
    await page.evaluate(v => { requests.bps = v; }, bps);
    await request('40');
    await finish(price, ticker);
    assert.equal(await dialogs.count(), 0, 'unusable price or backing must fail closed');
    assert.equal(await page.isEnabled('#btnBuyQuote'), true, 'retry must remain available');
  }
  await page.evaluate(() => { requests.bps = 20000; state.autoOpsec = true; });
  await request('40');
  await finish(40000);
  assert.match(await dialogs.innerText(), /privately/);
  await page.click('[data-confirm=no]');
  assert.equal(await page.evaluate(() => requests.submitted.length), 0, 'cancel cannot start a deposit');
  await page.evaluate(() => { requests.unpriced = true; });
  await request('40');
  await finish(40000);
  assert.equal(await dialogs.count(), 0, 'a missing mint price cannot confirm a zero USDm private deposit');
  await page.evaluate(() => {
    state.autoOpsec = false;
    state.buyGet = 'COIN';
    document.getElementById('buyPayoutAddr').value = 'test-only-destination';
  });
  await request('40');
  await finish(40000);
  await finish(200, 'XMR');
  assert.match(await dialogs.innerText(), /Swap BTC to XMR/);
  const breakdown=await dialogs.innerText();
  for (const detail of ['0.0010032 BTC','0.05 XMR','1 piece','$9.959','$0.039','$0.002']) assert.ok(breakdown.includes(detail),breakdown);
  assert.equal(await page.evaluate(()=>requests.preview.usdmAmount),20);
  await page.evaluate(() => { document.getElementById('buyPayoutAddr').value = 'different'; });
  await page.click('[data-confirm=yes]');
  assert.equal(await page.evaluate(() => requests.submitted.length), 0, 'a different payout needs a fresh confirmation');
  await page.evaluate(()=>{requests.wrongChange=true;});
  await request('40'); await finish(40000); await finish(200,'XMR');
  assert.equal(await dialogs.count(),0,'a one-unit remainder discrepancy stops confirmation');
  assert.match(await page.innerText('#buyRows'),/do not balance/);
  await page.evaluate(()=>{requests.wrongChange=false;});
  await request('40'); await finish(40000); await finish(200,'XMR');
  await page.click('[data-confirm=yes]');
  const reviewed = await page.evaluate(()=>requests.submitted.splice(0));
  assert.equal(reviewed.length,1);
  assert.equal(reviewed[0].args.reviewId,'a'.repeat(64));
  assert.equal(reviewed[0].args.payoutTo,'different');
  await page.evaluate(() => { state.buyGet = 'USDM'; });
  await request('40');
  await finish(40000);
  await page.click('[data-confirm=yes]');
  assert.deepEqual(await page.evaluate(() => requests.submitted.map(s => [s.cmd, s.args.asset, s.args.usdmAmount])),
    [['wallet_buy_swap', 'BTC', 20]]);
  assert.equal(await page.evaluate(()=>requests.submitted[0].args.reviewId),'c'.repeat(64));
  assert.deepEqual(await page.evaluate(()=>requests.approvals),
    [{reviewId:'c'.repeat(64),hasDialog:true,hasWarning:true,exact:true}],'one confirmed order with the exact review');
  for (const patch of [{usdm_out:20.00000001},{queued:true},{review_id:'b'.repeat(64)},
    {backing_pct:199.99},{reason:'stale'},{reserve_ready:false},{deposit_address:''},
    {deposit_atomic:102001,deposit_quote:{asset:'BTC',atomic:'102001',decimals:8}}]){
    await page.evaluate(v=>{requests.order=v;},patch);
    await request('40'); await finish(40000);
    await page.click('[data-confirm=yes]');
    assert.match(await page.innerText('#buyRows'),/does not match your review/,JSON.stringify(patch));
    assert.equal(await page.locator('#buyDepAddr').count(),0);
  }
  await page.evaluate(()=>{requests.order={};});
  await request('40');await finish(40000);await page.click('[data-confirm=yes]');
  assert.match(await page.innerText('#buyRows'),/0\.00102 BTC — send exactly/);
  await page.evaluate(()=>{stopSwapPoll();requests.submitted=[];
    window.pendingBuy=_nativeSwapCall('nativeSwap',{from:'BTC',to:'USDm',usd:40});});
  await page.waitForFunction(()=>requests.prices.length>0,null,{timeout:1000});
  await finish(40000);
  assert.match(await dialogs.innerText(),/0\.00102 BTC/);
  await page.click('[data-confirm=yes]');
  const appOrder=await page.evaluate(async()=>{const order=await pendingBuy;stopSwapPoll();
    return [order.kind,order.swap.swap_id,requests.submitted.map(s=>[s.args.usdmAmount,s.args.reviewId])];});
  assert.deepEqual(appOrder,['deposit','local-order',[[20,'c'.repeat(64)]]]);
  const approvals=await page.evaluate(()=>requests.approvals);
  assert.equal(approvals.length,11,'one command for each confirmed attempt including rejected receipts');
  assert.ok(approvals.every(a=>a.reviewId==='c'.repeat(64) && a.hasDialog && a.hasWarning && a.exact));
  // Both restored wallets start empty. A mint label and any positive
  // balance are insufficient if the receipt belongs to another deposit.
  const cash=n=>({balance_verified:true,verdict:'verified',atomic:n,final_atomic:n,pending_atomic:0,
    confirming_atomic:0,settling_atomic:0,pending_change_atomic:0});
  for (const [asset,amount,units,decimals,review,want] of [
    ['BTC','0.00102','102000',8,text,2000000000],
    ['XMR','0.200000000001','200000000001',12,precise,2000000999]
  ]) {
    const order={text:review,asset,amount,swapId:'order-A',address:'local-reserve',opening:cash(0)};
    const receipt={swap_id:'order-A',asset,status:'minted',deposit_address:order.address,deposit_atomic:Number(units),
      deposit_quote:{asset,decimals,atomic:units},mint_height:10,credit_final:true,credit_atomic:String(want),usdm_out:want/1e8};
    const match=(r=receipt,o=order)=>settlement.restoredMintTarget(o,r);
    assert.equal(match(),want);
    for(const patch of [{swap_id:'order-B'},{deposit_address:'elsewhere'},{mint_height:0},{credit_final:false},
      {credit_atomic:String(want-1)},{usdm_out:(want+1)/1e8},{coin_atomic:1},{then_pay:{}},{status:'redeemed'},
      {deposit_atomic:Number(units)+1},{deposit_quote:{...receipt.deposit_quote,atomic:String(BigInt(units)-1n)}},
      {deposit_quote:{...receipt.deposit_quote,decimals:decimals+1}},{ok:false},{queued:true},{reclaim:[0,'']}]){
      assert.equal(match({...receipt,...patch}),null,JSON.stringify(patch));
    }
    assert.equal(match(receipt,{...order,opening:cash(1)}),null);
    assert.equal(match(receipt,{...order,opening:{...cash(0),settling_atomic:1}}),null);
    assert.equal(match(receipt,{...order,amount:'1'}),null);
    assert.ok(settlement.finalCash(cash(want),match()));
    assert.ok(!settlement.finalCash(cash(1),match()));
    assert.ok(!settlement.finalCash(cash(want-1),match()));
    assert.ok(!settlement.finalCash({...cash(want),pending_atomic:1},match()));
    const showOrder = async () => page.evaluate(row=>{
      switchView('buy');
      renderSwapCard(row);
    },{...receipt,status:'awaiting_deposit',credit_final:false,credit_atomic:null,mint_height:0});
    await showOrder();
    const start=await settlement.restoredOrder(page,async cmd=>cmd==='wallet_balance'?cash(0):null,
      review,asset,amount,order.address);
    assert.deepEqual(start,order);
    for (const flags of [{credit_final:false},{queued:true},{ok:false},{error:'unavailable'},{reclaim:[0,'']}]) {
      await page.evaluate(row=>renderSwapCard(row),{...receipt,...flags});
      assert.match(await page.innerText('#buyRows'),/USDm credit unverified/);
      assert.equal(await page.locator('#btnRedeemSwap').count(),0);
    }
    await page.evaluate(row=>renderSwapCard(row),{...receipt,then_pay:{status:'waiting'}});
    assert.match(await page.innerText('#buyRows'),/onward payout is tracked separately/);
    assert.equal(await page.locator('#btnRedeemSwap').count(),0);
    for (const [width,fresh] of [[390,want],[390,want-1],[1280,want]]) {
      await page.setViewportSize({width,height:844});
      await showOrder();
      await page.evaluate(({receipt,balance})=>{
        requests.balance=balance;
        renderSwapCard(receipt);
      },{receipt,balance:{...cash(want),usdm:want/1e8,settling_usdm:0,pending_usdm:0,pending_change_usdm:0,
        assets:{},assets_atomic:{},max_send_atomic:{}}});
      assert.match(await page.innerText('#buyRows'),/✓ Minted/);
      const read=async (cmd,args)=>cmd==='wallet_swap_status' && args.swapId===order.swapId ? receipt :
        cmd==='wallet_balance' ? cash(fresh) : null;
      const funded=await settlement.restoredMintVisible(page,read,start,1200);
      assert.equal(funded,fresh===want,asset+' exact credit '+await page.innerText('#homeBalanceSub'));
    }
    await page.setViewportSize({width:390,height:844});
  }
  await page.evaluate(()=>{requests.balance=null;switchView('buy');});
  console.log('Buy quote browser checks passed for concurrent requests, amount changes, reserve ratio, invalid prices, cancellation and confirmation.');
  const deposits = await page.evaluate(async () => {
    const rows = document.getElementById('buyRows');
    const quote = (asset, atomic, decimals) => ({
      swap_id: 'local', status: 'awaiting_deposit', deposit_address: 'example', asset,
      pay_usd: 40, usdm_out: 20, deposit_atomic: Number(atomic), deposit_quote: { asset, atomic, decimals }
    });
    const btc = quote('BTC', '100320', 8);
    const card = q => {
      renderSwapCard(q);
      return {text:rows.textContent, target:!!rows.querySelector('#buyDepQr,#buyDepAddr,#btnCopyDep')};
    };
    const checks = [];
    const expect = (name, ok) => { if (!ok) checks.push(name); };
    const initial = card({...btc, deposit_amount:0.0010032});
    expect('initial quote', initial.target && initial.text.includes('0.0010032 BTC'));
    rows.replaceChildren();
    const restored = card(btc);
    expect('restored atomic amount', restored.target && restored.text.includes('0.0010032 BTC') && !restored.text.includes('40 BTC'));
    expect('updated quote', card(quote('BTC', '100321', 8)).text.includes('0.00100321 BTC'));
    expect('piconero precision', card(quote('XMR', '9007199254740993', 12)).text.includes('9007.199254740993 XMR'));
    for (const [name, q] of [['missing', {...btc, deposit_quote:null}], ['wrong coin', {...btc, asset:'XMR'}],
      ['wrong count', {...btc, deposit_atomic:100319}], ['zero', quote('BTC','0',8)],
      ['overflow', quote('BTC','18446744073709551616',8)], ['bad scale', quote('BTC','1',-1)]]) {
      const r = card(q);
      expect(name, !r.target && !r.text.includes('send exactly') && r.text.includes('unavailable'));
    }
    for (const status of ['cancelled','reclaimed','published','deposit_detected','minted','redeemed']) {
      const r = card({...btc, status});
      expect(status, !r.target && !r.text.includes('send exactly'));
    }
    renderSatDeposit(quote('XMR','9007199254740993',12),'XMR',rows);
    expect('exact SAT order deposit', rows.textContent.includes('9007.199254740993 XMR'));
    renderSatDeposit(btc, 'XMR', rows);
    expect('wrong SAT order coin', !rows.querySelector('[data-dep-copy]'));
    renderSatDeposit({...btc,status:'awaiting_reserve'}, 'BTC', rows);
    expect('no payment to an unready reserve', !rows.querySelector('[data-dep-copy]') && !rows.textContent.includes('Send exactly'));
    expect('funded by wallet', !card({...btc, funded_txid:'local'}).target);
    expect('reclaim pending', !card({...btc, xmr_way_back:{reclaim_atomic:1}}).target);
    const original = window.__TAURI__.core.invoke, pending = [];
    window.__TAURI__.core.invoke = (cmd, args) => cmd === 'wallet_qr_svg'
      ? new Promise(resolve => pending.push(resolve)) : original(cmd,args);
    for (const isSat of [false,true]) {
      const draw = q => isSat ? renderSatDeposit(q,'BTC',rows) : card(q);
      draw({...btc,deposit_address:'first'});
      draw({...btc,deposit_address:'second'});
      const [first,second] = pending.splice(0);
      second('<svg><title>second</title></svg>');
      await new Promise(r => setTimeout(r,0));
      first('<svg><title>first</title></svg>');
      await new Promise(r => setTimeout(r,0));
      expect('late QR ' + isSat, rows.querySelector('.dep-qr')?.textContent === 'second');
    }
    window.__TAURI__.core.invoke = original;
    return checks;
  });
  assert.deepEqual(deposits, [], 'deposit display failures');
  console.log('Buy, restored swaps and SAT show exact deposits and suppress invalid or closed payment instructions.');
  await page.evaluate(() => {
    const invoke = window.__TAURI__.core.invoke;
    Object.assign(requests, { quotes: [], payouts: [], stake: [], stakes: [], extraPrices: 0 });
    window.__TAURI__.core.invoke = async (cmd, args) => {
      if (cmd === 'wallet_asset_price') { requests.extraPrices++; return { asset: args.asset, usd: 1 }; }
      if (cmd === 'wallet_cash_out_quote') return new Promise(resolve => requests.quotes.push({ args, resolve }));
      if (cmd === 'wallet_my_stake') return new Promise(resolve => requests.stake.push(resolve));
      if (cmd === 'wallet_cash_out' || cmd === 'wallet_stake') {
        (cmd === 'wallet_cash_out' ? requests.payouts : requests.stakes).push(args);
        throw new Error('end of local test');
      }
      return invoke(cmd, args);
    };
    state.sellDest = 'vault';
    state.sellAsset = 'BTC';
    state.autoOpsec = true;
    state.buyMode = 'sell';
    document.getElementById('sellAmount').value = '11';
    document.getElementById('btnSellUsdm').disabled = false;
  });
  const quote = async (overrides = {}) => {
    await page.waitForFunction(() => requests.quotes.length > 0, null, { timeout: 3000 });
    await page.evaluate(overrides => {
      const { args, resolve } = requests.quotes.shift();
      resolve({ asset: args.asset, usdm_requested: args.usdmAmount, fast: args.fast,
        review_id:'b'.repeat(64), app_fee_atomic:'1100000',
        pieces: [{ burn_atomic: 1000000000, piece_atomic: 25000 }], parts_total: 1, price: '40000',
        scale: 1, network_fee_usdm: 0.002, remainder_usdm: 0.998,
        bitcoin_fee_known: true, bitcoin_fee_sats: 100, bitcoin_fee_sats_per_piece: 100, ...overrides });
    }, overrides);
  };
  const submit = () => page.evaluate(() => { window.payoutDone = doCashOut(); });
  const done = () => page.evaluate(() => window.payoutDone);
  if (process.argv.includes('--stake')) {
    assert.deepEqual(await page.evaluate(async () => {
      const observe = async (read, pending) => {
        const result = read();
        requests.stake.shift()({ staked_atomic:'500000000', usdm: 5, pending_usdm: pending });
        return result;
      };
      return [await observe(_stakeTotalNow, 2), await observe(chainCheck.stakePosition(500000001n), 2),
        await observe(chainCheck.stakePosition(499999999n), 0), await observe(chainCheck.stakePosition(500000000n), 0)];
    }), [500000000n, null, null, 'observed'], 'readiness alone does not move stake or establish finality');
    await page.evaluate(() => {
      state.view = 'earn';
      document.getElementById('btnStake').disabled = false;
      document.getElementById('stakeAmount').value = '5';
      window.action = doStake();
    });
    assert.equal(await dialogs.count(), 0, 'read the position before asking for approval');
    await page.evaluate(() => requests.stake.shift()({ staked_atomic:'500000000', usdm: 5, pending_usdm: 0 }));
    assert.match(await dialogs.innerText(), /You stake/);
    await page.evaluate(() => { document.getElementById('stakeAmount').value = '6'; });
    await page.click('[data-confirm=yes]');
    await page.evaluate(() => window.action);
    assert.equal(await page.evaluate(() => requests.stakes.length), 0);
    await page.evaluate(() => {
      window.action = doStake();
      requests.stake.shift()({ staked_atomic:'500000000', usdm: 5, pending_usdm: 0 });
    });
    await page.click('[data-confirm=yes]');
    await page.evaluate(() => window.action);
    assert.deepEqual(await page.evaluate(() => requests.stakes), [{ amountUsdm: 6, lockTier: 0 }]);
    console.log('Stake read before confirmation, stale amount refused, one confirmed request.');
  } else {
    await submit();
    await quote();
    const lines = await dialogs.innerText();
    assert.match(lines, /\$0\.002/, 'two network payments per piece');
    assert.match(lines, /\$9\.96/, 'estimate uses the price in the cash-out plan');
    await page.evaluate(() => { state.autoOpsec = false; });
    await page.click('[data-confirm=yes]');
    await done();
    assert.equal(await page.evaluate(() => requests.payouts.length), 0);
    await submit();
    await page.evaluate(() => { state.sellDest = 'outside'; });
    await quote();
    await done();
    assert.equal(await dialogs.count(), 0, 'destination changed during pricing');
    await page.evaluate(() => { state.sellDest = 'vault'; });
    for (const invalid of [{ asset: 'XMR' }, { network_fee_usdm: 0 }, { pieces: [] }, { price: '0' }, { fast: false }, { usdm_requested: 7 }]) {
      await submit();
      await quote(invalid);
      await done();
      assert.equal(await dialogs.count(), 0, 'invalid plan refused');
    }
    await page.evaluate(() => { window.preview = sellRecompute(); window.payoutDone = doCashOut(); void doCashOut(); });
    assert.equal(await page.evaluate(() => requests.quotes.length), 1);
    await quote();
    await page.evaluate(() => window.preview);
    assert.match(await dialogs.innerText(), /Fast is on/);
    await page.click('[data-confirm=yes]');
    await done();
    assert.deepEqual(await page.evaluate(() => requests.payouts), [{ usdmAmount: 11, asset: 'BTC', payoutTo: '', fast: true, reviewId:'b'.repeat(64) }]);
    assert.equal(await page.evaluate(() => requests.extraPrices), 0);
    console.log('Cash-out preview and confirmation share a quote, preserve fees and refuse changed inputs or invalid plans.');
  }
} finally {
  await browser.close();
}
