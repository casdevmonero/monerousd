// Check what the actual native registry offers. This checks menus only.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const ui=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../dist');
const {coins}=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
assert.ok(coins.length && new Set(coins.map(c=>c.sym)).size === coins.length);
const {chromium}=createRequire(import.meta.url)(process.env.UI_PIN_PLAYWRIGHT);
const browser=await chromium.launch({headless:true});
try {
  const page=await browser.newPage({viewport:{width:360,height:780}});
  const origin='http://tauri.localhost', errors=[];
  page.setDefaultTimeout(3000);
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',r=>{
    const url=new URL(r.request().url()), file=path.resolve(ui,'.'+url.pathname);
    if(url.origin!==origin || !file.startsWith(ui+path.sep) || !fs.existsSync(file)) return r.abort();
    return r.fulfill({path:file});
  });
  await page.addInitScript(rows=>{
    window.__TAURI__={core:{invoke:async cmd=>{
      if(cmd==='wallet_bridge_coins') return {coins:rows};
      if(cmd==='wallet_auto_opsec') return {on:true};
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  },coins);
  await page.goto(origin+'/index.html');
  const actual=await page.evaluate(async()=>{
    showScreen('screen-home');
    state.autoOpsec=true;
    state.buyMode='buy';
    switchView('buy');
    await loadBuy();
    const {routes}=await _nativeSwapCall('nativeAssets',{});
    return {routes,menus:['buy','sell'].map(side=>[...document.querySelectorAll('#'+side+'AssetSeg [data-asset]')].map(b=>b.dataset.asset))};
  });
  const symbols=coins.filter(c=>c.usdm).map(c=>c.sym);
  assert.deepEqual(actual.menus,[symbols,symbols]);
  for (const c of coins) {
    for(const [from,to,enabled,type] of [[c.sym,'USDm',c.usdm,'add'],['USDm',c.sym,c.usdm_cashout,'cashout'],
        [c.sym,'SAT',c.pool,'wallet'],['SAT',c.sym,c.pool,'wallet']]){
      const routes=actual.routes.filter(r=>r.from===from && r.to===to);
      assert.deepEqual(routes.map(r=>r.kind),enabled?[type]:[],from+' to '+to);
    }
  }
  console.log('Native registry matched both menus and both directions for',coins.length,'coins. USDm reserves',symbols);
  // A future holding may have neither a reserve nor a SAT pool.
  const unsupported=await page.evaluate(async()=>{
    const row={...BRIDGE_COINS[0],sym:'LOCAL',pool:false,usdm:false,usdm_cashout:false};
    BRIDGE_COINS.push(row,{...row,sym:'UNLISTED',pool:undefined});
    NATIVE_ASSETS=BRIDGE_COINS.concat(OWN_ASSETS);
    const {routes}=await _nativeSwapCall('nativeAssets',{});
    await satPoolButtons();
    const unlisted=s=>s==='LOCAL' || s==='UNLISTED';
    return [
      ...routes.filter(r=>unlisted(r.from) || unlisted(r.to)),
      ...[...document.querySelectorAll('#satCoinSeg [data-coin]')].map(b=>b.dataset.coin).filter(unlisted),
      ...(await swapTargets(BRIDGE_COINS[0].sym)).filter(unlisted),
      ...await swapTargets('LOCAL'), ...await swapTargets('UNLISTED')
    ];
  });
  assert.deepEqual(unsupported,[]);
  // A removed destination must also disappear from the actual holding form.
  // A previously selected route cannot survive the registry change.
  const bitcoin = await page.evaluate(async () => {
    const source = satCoinRow('BTC');
    const other = BRIDGE_COINS.find(c => c.sym !== 'BTC' && hasSatPool(c));
    const before = [source.pool,other.pool];
    try {
      state.btcSwapTo = other.sym;
      other.pool = false;
      await btcSwapForm();
      const visible = [...document.querySelectorAll('#btcSwapSeg [data-to]')].map(b => b.dataset.to);
      const active = document.querySelector('#btcSwapSeg .active')?.dataset.to;
      const expected = await swapTargets('BTC');
      source.pool = false;
      await btcSwapForm();
      const direct = [...document.querySelectorAll('#btcSwapSeg [data-to]')].map(b => b.dataset.to);
      return {visible,expected,active,direct,removed:other.sym};
    } finally {
      [source.pool,other.pool] = before;
    }
  });
  assert.ok(!bitcoin.visible.includes(bitcoin.removed), 'Bitcoin menu still offers a disabled pool');
  assert.deepEqual(bitcoin.visible,bitcoin.expected);
  assert.equal(bitcoin.active,'USDm');
  assert.deepEqual(bitcoin.direct,['USDm']);
  assert.deepEqual(errors,[]);
  console.log('No routes offered for a holding without a reserve or pool');
} finally {await browser.close();}
