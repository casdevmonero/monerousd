// Offline UI with disposable native command responses. No funds or external network.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.resolve(here, '../dist');
let pw = process.env.UI_PIN_PLAYWRIGHT;
for (let d = here; !pw && d !== path.dirname(d); d = path.dirname(d)) {
  const dir = path.join(d, 'monerousd-ide/node_modules/playwright-core');
  if (fs.existsSync(dir)) pw = dir;
}
const synthetic = [
  ['BTC',8,'entry_mix','vault'], ['XMR',12,'own_chain_shielded','subaddress'],
  ['ETH',9,'public_one_time'], ['SOL',9,'public_one_time'], ['ZEC',8,'own_chain_shielded'],
  ['TEST',6,'own_chain_shielded'], ['POOL',8,'entry_mix']
].map(([sym,decimals,deposit_opsec,usdm_destination='external']) =>
  ({sym,name:sym,decimals,deposit_opsec,usdm_destination,usdm:sym!=='POOL',usdm_cashout:sym!=='POOL',pool:true,
    deposit_pieces:['10000000']}));
const rows = process.argv[2] ? JSON.parse(fs.readFileSync(process.argv[2],'utf8')).coins.concat(synthetic.slice(-2)) : synthetic;
for (const row of synthetic.slice(0,5)) {
  const actual = rows.find(c=>c.sym===row.sym);
  assert.ok(actual?.usdm && actual.usdm_cashout, row.sym+' reserve');
  for (const key of ['decimals','deposit_opsec','usdm_destination']) assert.equal(actual[key],row[key],row.sym+' '+key);
}
const browser = await createRequire(import.meta.url)(pw).chromium.launch({headless:true});
try {
  const page = await browser.newPage({viewport:{width:360,height:780}});
  page.setDefaultTimeout(3500);
  const origin='http://tauri.localhost', errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*', route=>{
    const url=new URL(route.request().url()), file=path.resolve(dist, '.'+url.pathname);
    if(url.origin!==origin || !file.startsWith(dist+path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({path:file});
  });
  await page.addInitScript(coins=>{
    window.rig={sales:[],deposits:[],orders:[],quotes:[]};
    window.__TAURI__={core:{invoke:async(cmd,a)=>{
      if(cmd==='wallet_bridge_coins') return {coins};
      if(cmd==='wallet_governance') return {mint_ratio_bps:20000};
      if(cmd==='wallet_auto_opsec') return {on:true};
      const asset=a?.asset, row=coins.find(r=>r.sym===asset);
      if(cmd==='wallet_asset_price' && a.mintUsdm===undefined)
        return {asset,usd:2*10**(row.decimals-7),epoch:8};
      if(cmd==='wallet_asset_price' || cmd==='wallet_buy_swap'){
        const review_id='c'.repeat(64), deposit_atomic=10000000;
        const deposit_quote={asset,atomic:String(deposit_atomic),decimals:row.decimals+(rig.incorrect?1:0)};
        if(cmd==='wallet_asset_price'){
          rig.deposits.push(a);
          return {asset,review_id,deposit_atomic,deposit_quote,backing_bps:20000,cash_bps:10,
            mint_atomic:'100000000',fee_atomic:'100000',sweep_atomic:'0'};
        }
        rig.orders.push(a);
        return {asset,review_id,deposit_atomic,deposit_quote,swap_id:'test-'+asset,usdm_out:1,pay_usd:2,
          status:'awaiting_deposit',backing_pct:200,reserve_ready:true,deposit_address:'local-'+asset};
      }
      if(cmd==='wallet_cash_out_quote' || cmd==='wallet_cash_out'){
        const quote=cmd==='wallet_cash_out_quote';
        (quote?rig.quotes:rig.sales).push(a);
        return {review_id:'a'.repeat(64),plan_id:'test',asset,fast:a.fast,usdm_requested:a.usdmAmount,
          app_fee_atomic:'1000200',app_fee_usdm:0.010002,network_fee_usdm:0.002,remainder_usdm:0,
          price:'1000000000',scale:10000001,bitcoin_fee_sats:0,bitcoin_fee_known:true,bitcoin_fee_sats_per_piece:0,
          parts_total:1,parts_sent:quote?0:1,parts_pending:quote?1:0,
          pieces:[{status:quote?'pending':'staged',burn_atomic:1000000000,piece_atomic:10000001,payout_to:a.payoutTo}]};
      }
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  },rows);
  await page.goto(origin+'/index.html');
  await page.evaluate(async()=>{
    showScreen('screen-home');state.autoOpsec=true;state.buyMode='buy';switchView('buy');
    await loadBridgeCoins();
  });
  await page.waitForSelector('#buyAssetSeg [data-asset]');
  for (const seg of ['buy','sell']) {
    const labels=await page.locator('#'+seg+'AssetSeg [data-asset]').evaluateAll(bs=>bs.map(b=>b.dataset.asset));
    assert.deepEqual(labels,rows.filter(r=>r.usdm).map(r=>r.sym),seg);
  }
  const dialog=page.locator('[role="dialog"]');
  for (const row of rows.filter(r=>r.usdm && r.usdm_destination==='external')) {
    await page.click('#buyAssetSeg [data-asset="'+row.sym+'"]');
    assert.equal(await page.locator('#buyGetCoin').isVisible(),false);
    await page.fill('#buyAmount','2');
    await page.click('#btnBuyQuote');
    const exact=String(10000000/10**row.decimals)+' '+row.sym;
    assert.ok((await dialog.innerText()).includes(exact),exact);
    await dialog.getByText('Get deposit address',{exact:true}).click();
    await page.waitForFunction(s=>rig.orders.at(-1)?.asset===s,row.sym);
    assert.equal(await page.evaluate(()=>rig.orders.at(-1).usdmAmount),1);
    await page.waitForFunction(s=>document.querySelector('#buyRows').innerText.includes('local-'+s),row.sym);
  }
  await page.evaluate(()=>{rig.incorrect=true;});
  await page.click('#btnBuyQuote');
  await page.waitForFunction(()=>document.querySelector('#buyRows').innerText.includes('could not be verified'));
  assert.equal(await page.evaluate(()=>rig.orders.length),4);
  await page.locator('.view.active .m-tab').filter({hasText:/^Sell$/}).click();
  await page.fill('#sellAmount','10.002');
  for(const row of rows.filter(r=>r.usdm && r.usdm_destination==='external')){
    await page.click('#sellAssetSeg [data-asset="'+row.sym+'"]');
    const address=page.locator('#sellPayoutAddr');
    assert.ok(await address.isVisible());
    assert.equal(await address.inputValue(),'');
    assert.equal(await page.locator('#sellDestSeg [data-dest="vault"]').isVisible(),false);
    await page.click('#btnSellUsdm');
    assert.equal(await dialog.count(),0);
    await address.fill('local-'+row.sym);
    await page.click('#btnSellUsdm');
    const exact=String(10000001/10**row.decimals)+' '+row.sym;
    assert.ok((await dialog.innerText()).includes(exact),exact);
    await dialog.getByText('Cash out',{exact:true}).click();
    await page.waitForFunction(s=>rig.sales.at(-1)?.asset===s,row.sym);
    assert.equal(await page.evaluate(()=>rig.sales.at(-1).payoutTo),'local-'+row.sym);
  }
  await page.evaluate(async()=>{
    BRIDGE_COINS=BRIDGE_COINS.map(c=>({...c,usdm_cashout:c.sym!=='SOL' && c.usdm}));
    await loadBuy();
  });
  await page.click('#sellAssetSeg [data-asset="SOL"]');
  assert.equal(await page.locator('#btnSellUsdm').isDisabled(),true);
  assert.equal(await page.evaluate(()=>_nativeRoute('USDm','SOL')),null);
  assert.equal(await page.evaluate(()=>_nativeRoute('POOL','USDm')),null);
  assert.equal(await page.evaluate(()=>rig.sales.length),4);
  assert.deepEqual(errors,[]);
  console.log('USDm registry, protected deposit review, exact cash-out units, external addresses and unsupported routes passed');
} finally { await browser.close(); }
