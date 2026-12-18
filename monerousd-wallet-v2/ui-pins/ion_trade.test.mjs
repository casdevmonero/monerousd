// Real confirmation page, synthetic pool reads and a local command log.
import {createRequire} from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
import {confirmationView,ionSwapReview,ionAddReview,ionTradeReview,ionShareReview} from './settlement.mjs';

const here=path.dirname(fileURLToPath(import.meta.url)), dist=path.resolve(here,'../dist');
let pkg=process.env.UI_PIN_PLAYWRIGHT;
for(let dir=here; !pkg && dir!==path.dirname(dir);dir=path.dirname(dir)){
  const candidate=path.join(dir,'monerousd-ide/node_modules/playwright-core');
  if(fs.existsSync(candidate)) pkg=candidate;
}
const {chromium}=createRequire(import.meta.url)(pkg || 'playwright-core');
const browser=await chromium.launch({headless:true});
try {
  const page=await browser.newPage(), origin='http://tauri.localhost', errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  page.setDefaultTimeout(1500);
  await page.route('**/*',route=>{
    const u=new URL(route.request().url()), file=path.join(dist,decodeURIComponent(u.pathname));
    if(u.origin!==origin || !file.startsWith(dist+path.sep) || !fs.existsSync(file))return route.abort();
    return route.fulfill({path:file});
  });
  await page.addInitScript(()=>{
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='dapp_provider_ion_pool')return structuredClone(window.pools[args.token]);
      if(cmd==='dapp_provider_ion_position' && args.addToken!=null)
        return {add_quote:{token:args.token,token_atomic:args.addToken,usdm_atomic:args.addUsdm,parts:1,fee_atomic:'100000'}};
      if(cmd==='dapp_provider_ion_position')return {share_quote:structuredClone(window.pools[args.token].quote)};
      if(!['dapp_provider_ion_swap','dapp_provider_ion_order','dapp_provider_ion_claim',
          'dapp_provider_ion_remove','dapp_provider_ion_remove_locked','dapp_provider_ion_lock','dapp_provider_ion_unlock'].includes(cmd)) throw Error('offline');
      window.writes.push({cmd,args});
      return {local:true};
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const a='ab'.repeat(32), b='cd'.repeat(32), big='9007199254740993', max='18446744073709551615';
  const fees={
    pool:{pool_bps:20,creator_bps:5,protocol_bps:3,publisher_bps:2,total_bps:30},
    curve:{pool_bps:50,creator_bps:15,protocol_bps:10,publisher_bps:5,total_bps:80}
  };
  const pool=(token,symbol,kind)=>({status:'OK',ready:true,found:true,fees:structuredClone(fees),
    order_cost:{network_atomic:'100000',creator_atomic:'1'},
    pool:{token,symbol,kind,price_e12:2000000000000,fee:{...fees[kind]}}});
  const failures=[];
  let cases=0;
  async function review(name,method,args,expect,change=()=>{},approve=true){
    cases++;
    const pools={[a]:pool(a,'ALP','pool'),[b]:pool(b,'BET','curve')};
    change(pools);
    await page.evaluate(({pools,method,args})=>{
      Object.assign(window,{pools,writes:[],result:null});
      _dappProviderCall(method,args).then(()=>window.result='submitted',()=>window.result='refused');
    },{pools,method,args});
    await page.waitForFunction(()=>window.result!==null || document.querySelector('.confirm-dialog'));
    const dialog=page.locator('.confirm-dialog');
    let sheet=null;
    if(await dialog.count()){
      sheet=await dialog.evaluate(confirmationView);
      const fits=await dialog.evaluate(d=>{
        const buttons=[...d.querySelectorAll('[data-confirm]')].map(b=>b.getBoundingClientRect());
        const content=d.querySelector('.confirm-payment') || d;
        return buttons.length===2 && buttons.every(b=>b.left>=0 && b.right<=innerWidth && b.bottom<=innerHeight && b.top>=0) &&
          content.scrollWidth<=content.clientWidth+1 && content.clientHeight>0 &&
          (content.scrollHeight<=content.clientHeight+1 || ['auto','scroll'].includes(getComputedStyle(content).overflowY));
      });
      if(!fits) failures.push(name+' clipped review');
      assert.deepEqual(await page.evaluate(()=>writes),[]);
      if(fits)await dialog.locator('[data-confirm="'+(approve&&expect?'yes':'no')+'"]').click();
      else await page.keyboard.press('Escape');
    }
    await page.waitForFunction(()=>window.result!==null);
    const result=await page.evaluate(()=>({result,writes}));
    try {
      if(!expect) assert.equal(sheet,null);
      else {
        assert.ok(sheet?.unique && sheet.warned);
        assert.equal(sheet.rows.at(-1).value,pools[a].quote ? '$0.002' : '$0.001');
        const extra=sheet.rows.filter(r=>r.label==='Creator payment');
        if(['ionBuy','ionClaim','ionAdd'].includes(method)) assert.equal(extra.length,0);
        else {
          assert.equal(extra.length,1);
          assert.equal(extra[0].value,pools[a].quote?'$0.00000002':'$0.00000001');
          assert.equal(extra[0].detail,pools[a].quote?'Maximum USDm debit $0.00200002':'Maximum USDm debit $0.00100001');
        }
        expect(sheet.rows,result.writes[0],sheet,pools);
      }
      assert.equal(result.writes.length,approve&&expect?1:0);
      assert.equal(result.result,approve&&expect?'submitted':'refused');
    } catch { failures.push(name); }
  }
  const opening={token:a,tokenAtomic:'100000000000',usdmAtomic:'200000000'};
  await review('opening a new pool','ionAdd',opening,(_rows,write,sheet)=>{
    assert.equal(ionAddReview(opening,'ALP',sheet),1);
    assert.equal(write.args.parts,1);
    assert.equal(write.args.x,opening.tokenAtomic);
    assert.equal(write.args.y,opening.usdmAtomic);
    assert.equal(ionAddReview(opening,'BET',sheet),0);
    for (const [i,field] of [[0,'value'],[1,'detail'],[2,'value'],[3,'detail'],[3,'value']]) {
      const altered=structuredClone(sheet);
      altered.rows[i][field]+='1';
      assert.equal(ionAddReview(opening,'ALP',altered),0);
    }
  },p=>{p[a].found=false;p[a].asset={symbol:'ALP'};delete p[a].pool;});
  const buy={token:a,usdmAtomic:'1001',minOut:big}, sell={token:a,tokenAtomic:big,minOut:'1'};
  const swap={from:a,to:b,tokenAtomic:'1001',minUsdm:'1001',minOut:big};
  await review('launch includes creator payment','ionLaunch',{token:a,tokenAtomic:big},(rows,write)=>{
    assert.equal(write.args.x,big);
  },p=>{p[a].found=false;p[a].asset={symbol:'ALP'};delete p[a].pool;});
  await review('missing native cost','ionSell',sell,null,p=>delete p[a].order_cost);
  await review('bad creator unit','ionSwap',swap,null,p=>p[a].order_cost.creator_atomic='0');
  await review('wrong network cost','ionSwap',swap,null,p=>p[a].order_cost.network_atomic='99999');
  const web3={from:a,to:b,tokenAtomic:'500000000',minUsdm:'1',minOut:'1'};
  await review('Web3 swap journey reads the visible review','ionSwap',web3,(_rows,write,sheet,pools)=>{
    const source={usdm:'3000000000',token:'90000000000'};
    const state={a:pools[a],b:pools[b],source,target:{...source}};
    assert.equal(ionSwapReview(web3,state,sheet),true);
    assert.equal(ionSwapReview({...web3,minOut:'2'},state,sheet),false);
    assert.equal(write.args.x,web3.tokenAtomic);
  },pools=>{
    for(const snap of Object.values(pools)){
      snap.pending=0;
      Object.assign(snap.pool,{token_atomic:'100000000000',usdm_atomic:'200000000',shares:'10000',settled_through:4});
    }
  });
  await review('exact purchase and rounded pool fee','ionBuy',buy,(rows,write)=>{
    assert.equal(rows[0].value,'$0.00001001');
    assert.equal(rows[1].detail,'90071992.54740993 ALP');
    assert.equal(rows[2].value,'$0.00000004');
    assert.match(rows[2].label,/0\.30%/);
    assert.deepEqual(write.args,{kind:0,token:a,x:'0',y:'1001',shares:'0',minOut:big});
  });
  await review('exact sale and one-unit floor','ionSell',sell,(rows,write)=>{
    assert.equal(rows[0].detail,'90071992.54740993 ALP');
    assert.equal(rows[0].value,'$180,143,985.09481986');
    assert.equal(rows[1].value,'$0.00000001');
    assert.match(rows[2].detail,/270215\.97764223 ALP/);
    assert.equal(write.args.x,big);
  });
  await review('each fee uses its own input','ionSwap',swap,(rows,write)=>{
    assert.equal(rows[1].detail,'90071992.54740993 BET');
    assert.equal(rows[2].value,'$0.00001001');
    assert.match(rows[3].detail,/0\.00000004 ALP/);
    assert.match(rows[4].label,/minimum/);
    assert.equal(rows[4].value,'$0.00000009');
    assert.deepEqual(write,{cmd:'dapp_provider_ion_swap',args:{from:a,to:b,x:'1001',minUsdm:'1001',minOut:big}});
  });
  await review('rate follows the snapshot','ionBuy',buy,rows=>{
    assert.match(rows[2].label,/0\.41%/);
    assert.equal(rows[2].value,'$0.00000005');
  },p=>{for(const v of [p[a].pool.fee,p[a].fees.pool])Object.assign(v,{pool_bps:31,total_bps:41});});
  await review('whole u64 and cancel','ionBuy',{...buy,usdmAtomic:max},rows=>{
    assert.equal(rows[0].value,'$184,467,440,737.09551615');
  },undefined,false);
  await review('unavailable token price','ionSell',sell,rows=>{
    assert.equal(rows[0].value,'No dollar price available');
    assert.equal(rows[0].detail,'90071992.54740993 ALP');
    assert.equal(rows[1].value,'$0.00000001');
  },p=>p[a].pool.price_e12=Number(big),false);
  for(const [width,height] of [[360,640],[320,568]]) {
    await page.setViewportSize({width,height});
    await review('mobile '+width,'ionSwap',{...swap,tokenAtomic:max,minUsdm:max},rows=>{
      assert.equal(rows[0].detail,'184467440737.09551615 ALP');
      assert.equal(rows[2].value,'$184,467,440,737.09551615');
    },undefined,false);
  }
  await page.setViewportSize({width:1280,height:720});
  for(const n of [Number(big),'18446744073709551616','1.5','1e3']) {
    await review('bad atomic input '+n,'ionSwap',{...swap,tokenAtomic:n},null);
  }
  for(const [name,change] of [
    ['node busy',p=>p[a].ready=false],['rejected read',p=>p[b].status='ERROR'],
    ['other pool',p=>p[b].pool.token=a],['missing pool fee',p=>delete p[a].pool.fee],
    ['fractional rate',p=>p[b].pool.fee.creator_bps=1.5],['wrong split',p=>p[b].pool.fee.total_bps++],
    ['schedule disagreement',p=>p[a].fees.pool.creator_bps++],['negative part',p=>p[a].pool.fee.publisher_bps=-1]
  ]) await review(name,'ionSwap',swap,null,change);
  const earnings=(x,y,change=()=>{})=>p=>{
    p[a].claim_cost={fee_atomic:'100000',return_atomic:'1'};
    Object.assign(p[a].pool,{creator_owed_token_atomic:x,creator_owed_usdm_atomic:y});
    change(p[a]);
  };
  for (const [method,params] of [['ionBuy',{token:a,usdmAtomic:'20000000',minOut:'1'}],
      ['ionSell',{token:a,tokenAtomic:'1000000000',minOut:'1'}],['ionClaim',{token:a}]]) {
    await review('settlement review '+method,method,params,(_rows,_write,sheet,pools)=>{
      const check=view=>ionTradeReview(method,params,pools[a].pool,view);
      assert.equal(check(sheet),true);
      for (const i of sheet.rows.keys()) {
        const altered=structuredClone(sheet);
        altered.rows[i].label+='?';
        assert.equal(check(altered),false);
        const value=structuredClone(sheet);
        value.rows[i].value='$999.99';
        assert.equal(check(value),false);
      }
    },earnings('500000','10001'));
  }
  const claimDebit=rows=>{
    assert.equal(rows[0].label,'Total debit now');
    assert.equal(rows[0].value,'$0.00100001');
    assert.match(rows[0].detail,/0\.00000001 USDm returned/);
    assert.match(rows.at(-1).label,/included/);
  };
  await review('claim keeps earnings separate from return','ionClaim',{token:a},(rows,write)=>{
    claimDebit(rows);
    assert.equal(rows[1].value,'$90,071,992.54740994');
    assert.equal(rows[1].detail,'90071992.54740993 USDm in fees + 0.00000001 USDm returned');
    assert.equal(rows[2].detail,'90071992.54740993 ALP');
    assert.equal(rows[2].value,'$180,143,985.09481986');
    assert.deepEqual(write,{cmd:'dapp_provider_ion_claim',args:{token:a}});
  },earnings(big,big));
  await review('token-only claim returns one unit','ionClaim',{token:a},rows=>{
    claimDebit(rows);
    assert.equal(rows[1].value,'$0.00000001');
    assert.equal(rows[2].detail,'0.00000001 ALP');
  },earnings('1','0'),false);
  await page.setViewportSize({width:320,height:568});
  await review('mobile maximum payout and cancel','ionClaim',{token:a},rows=>{
    claimDebit(rows);
    assert.equal(rows[1].value,'$184,467,440,737.09551615');
    assert.equal(rows[2].detail,'184467440737.09551615 ALP');
  },earnings(max,String(BigInt(max)-1n)),false);
  await page.setViewportSize({width:1280,height:720});
  for (const [name,change] of [
    ['no claimable fees',earnings('0','0')],['return would overflow',earnings('1',max)],
    ['rounded amount',earnings(Number(big),'1')],['missing amount',earnings('1',undefined)],
    ['negative amount',earnings('-1','1')],['different pool',earnings('1','1',s=>s.pool.token=b)],
    ['pending pool',earnings('1','1',s=>s.ready=false)],['failed pool',earnings('1','1',s=>s.status='ERROR')],
    ['missing cost',earnings('1','1',s=>delete s.claim_cost)],
    ['wrong network fee',earnings('1','1',s=>s.claim_cost.fee_atomic='99999')],
    ['zero return',earnings('1','1',s=>s.claim_cost.return_atomic='0')]
  ]) await review(name,'ionClaim',{token:a},null,change);
  const shares=(unit,change=()=>{})=>p=>{
    Object.assign(p[a].pool,{token_atomic:big,usdm_atomic:big,shares:big,locked_shares:'0',lock:{now_unit:100}});
    p[a].quote={token:a,unit,shares:big,parts:2,fee_atomic:'200000',
      removal:{reserves:[big,big,big,'0'],token_atomic:big,usdm_atomic:big}};
    change(p[a].quote);
  };
  for (const [method,params,unit,cmd] of [
    ['ionRemove',{},0,'remove'],['ionRemoveLocked',{unit:99},99,'remove_locked'],
    ['ionLock',{fromUnit:0,untilUnit:101},0,'lock'],['ionUnlock',{unit:99},99,'unlock']
  ]) {
    const requested={token:a,shares:big,...params};
    await review(method+' exact share review',method,requested,(_rows,_write,view,pools)=>{
      const pool=pools[a], notes=[String(BigInt(big)-1n),'1'];
      pool.pending=0;
      const locks=unit?[{unit,shares:big,unlock_secs:unit*60,notes}]:[];
      Object.assign(pool.pool,{batch:1,settled_through:10,creator_owed_token_atomic:'0',creator_owed_usdm_atomic:'0',locks});
      const position={token:'1',usdm:'1000000',shares:unit?'0':big,share_notes:unit?[]:notes,locked:locks};
      const check=v=>ionShareReview(method,requested,{pool,position},v);
      assert.equal(check(view),2);
      for(const index of view.rows.keys()){
        const bad=structuredClone(view);
        bad.rows[index].detail+='1';
        assert.equal(check(bad),0);
      }
    },shares(unit));
    await review(method+' all',method,{token:a,shares:'0',...params},(rows,write)=>{
      assert.equal(rows[0].detail,'90071992.54740993 shares');
      assert.equal(rows[1].value,'$90,071,992.54740993');
      assert.equal(rows[2].detail,'90071992.54740993 ALP');
      assert.equal(write.cmd,'dapp_provider_ion_'+cmd);
      assert.deepEqual(write.args,{token:a,shares:big,parts:2,...params});
    },shares(unit));
  }
  for(const [name,patch] of [['other unit',{unit:99}],['different token',{token:b}],['wrong fee',{fee_atomic:'100000'}],
    ['truncated shares',{shares:'1'}],['bad count',{parts:1.5}]]) {
    await review(name,'ionRemove',{token:a,shares:big},null,shares(0,q=>Object.assign(q,patch)));
  }
  const split=(unit,patch={})=>p=>{
    Object.assign(p[a].pool,{token_atomic:'10001',usdm_atomic:'10003',shares:'11000',locked_shares:'1000',lock:{now_unit:100}});
    p[a].quote={token:a,unit,shares:'6000',parts:2,fee_atomic:'200000',
      removal:{reserves:['10001','10003','11000','1000'],token_atomic:'5454',usdm_atomic:'5455',...patch}};
  };
  for(const unit of [0,99]){
    const params={token:a,shares:'6000',...(unit?{unit}:{})};
    const method=unit?'ionRemoveLocked':'ionRemove';
    await review(method+' split payout rounds per note',method,params,(rows,write)=>{
      assert.equal(rows[1].value,'$0.00005455');
      assert.equal(rows[2].detail,'0.00005454 ALP');
      assert.equal(write.args.parts,2);
    },split(unit));
    for(const [name,patch] of [['stale',{reserves:['10001','10002','11000','1000']}],['missing',{token_atomic:null}],
        ['inflated',{usdm_atomic:'5457'}],['short',{token_atomic:'5453'}],['refused',{ok:false}]])
      await review(method+' '+name,method,params,null,split(unit,patch));
  }
  console.log({cases,failures});
  assert.deepEqual(failures,[]);
  assert.deepEqual(errors,[]);
} finally {await browser.close();}
