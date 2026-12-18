// Exercise the shipped provider and notification tray with simulated wallet replies and time.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(process.argv[2] || new URL('../dist/app.js',import.meta.url), 'utf8');
function section(start,end) {
  const i = source.indexOf(start), j = source.indexOf(end,i+1);
  assert.ok(i >= 0 && j > i,start);
  return source.slice(i,j);
}
const code = [
  section('const _tray = []','async function _stakeTotalNow'),
  section('function walletReplyOk(', 'function potOfferText('),
  section('function atomicDecimal(', 'function usdAtomicText('),
  source.match(/const validPaymentAmount = [^\n]+/)[0],
  section('async function reviewAppPayment(', 'async function cashPaymentReview('),
  section('function paymentDecimal(', 'function showAssetSubmission('),
  section('function queuedCashSubmission(', 'async function doSend('),
  section('function verifiedSwapCredit(', 'function trackerStatus('),
  section('async function selectedSwap(', 'function resetBalanceView('),
  section('const _APP_MOVES =', 'function ionUnits('),
  section('async function _dappProviderCall(', 'const OWN_ASSETS ='),
].join('\n');
const receipt = {status:'pending',tx_hash:'21'.repeat(32),nullifier_hex:'31'.repeat(32),
  recipient_cm:'41'.repeat(32),sent_usdm:1.25,change_usdm:0,inputs:1,fee_usdm:0.001};
const spent = {confirmed:true,verdict:true,inputs:1,sent_atomic:'125000000'};
const swap = {swap_id:'order-A',status:'awaiting_deposit',asset:'COIN',usdm_out:1.25};
const credit = {...swap,status:'minted',mint_height:5,credit_final:true,credit_atomic:'125000000'};
const failures = [];
let count = 0;
async function check(name,method,reply,read,want,options={}) {
  const timers = [], calls = [];
  let now = 0, finish;
  const take = ms => { const i=timers.findIndex(t=>t.ms===ms); assert.ok(i>=0); return timers.splice(i,1)[0]; };
  const ctx = vm.createContext({
    state:{net:'local'}, _activitySession:new AbortController(), _paymentRevision:1,
    document:{getElementById:()=>({appendChild(){}}),createElement:()=>({remove(){}})},
    Date:{now:()=>now}, NETWORK_FEE_USD:0.001, WARN_IRREVERSIBLE:'',
    setTimeout:(f,ms)=>{ const timer={f,ms}; timers.push(timer); return timer; },
    clearTimeout:timer=>{ const i=timers.indexOf(timer); if(i>=0) timers.splice(i,1); },
    usdSendHold:()=>false, cashReviewTerms:async()=>({pieces:1,max_fee_atomic:100000,support:0,lines:[]}),
    usdAtomicText:String, confirmCost:async()=>true,
    _tauriInvoke:async()=>reply, _nativeSwapCall:async()=>reply,
    walletCore:async(cmd,args)=>{
      calls.push([cmd,args]);
      if(cmd==='wallet_balance') return {pending_change_usdm:0};
      if(cmd==='wallet_send_status'||cmd==='wallet_swap_status') {
        if(options.hold && !finish) return new Promise(resolve=>{finish=resolve;});
        return read;
      }
      throw Error('unexpected command');
    },
  });
  vm.runInContext(code,ctx);
  const result = await ctx._dappProviderCallTracked(method,{to:options.to||'USDm',from:'COIN',amount:'1.25'},
    options.site ? {site:'local-site'} : undefined);
  if(options.site) assert.equal(JSON.stringify(result),JSON.stringify({status:reply.status}));
  if(options.switchNet) ctx.state.net='other';
  const tick = timers.find(t=>t.ms===2500);
  if(tick) {
    now=options.at ?? 2500;
    const first=take(2500).f();
    const other=options.concurrent ? vm.runInContext('_tray.at(-1).check()',ctx) : null;
    if(options.hold) {
      const timer=timers.find(t=>t.ms===options.hold);
      if(timer) { now+=timer.ms; take(timer.ms).f(); }
      else { failures.push([name,'no read expiry']); finish(read); }
    }
    await first;
    if(options.hold) finish(read);
    if(other) assert.equal(await other,'landed');
    if(options.next && timers.some(t=>t.ms===4000)) {
      now=options.next;
      await take(4000).f();
    }
  }
  const item = vm.runInContext('_tray.at(-1)',ctx);
  const reads = calls.filter(([k])=>k!=='wallet_balance');
  ++count;
  try {
    assert.equal(item?.state || 'none',want);
    if(want==='landed' && method==='nativeSwap') {
      assert.equal(reads[0][0],'wallet_swap_status');
      assert.equal(reads[0][1].swap_id,swap.swap_id);
    } else if(want==='landed') {
      assert.equal(reads[0][0],'wallet_send_status');
      assert.equal(reads[0][1].nullifier_hex,receipt.nullifier_hex);
      assert.match(item.done,/input.*spent/);
    }
    if(options.switchNet) assert.equal(reads.length,0);
    if(options.reads!==undefined) assert.equal(reads.length,options.reads);
    if(options.message) assert.match(item.done,options.message);
    if(options.hold || options.concurrent) assert.ok(timers.every(t=>t.ms===9000||t.ms===4000));
  } catch { failures.push([name,item?.state || 'none',want]); }
}
await check('site status only','transfer',receipt,spent,'landed',{site:true});
await check('wrong principal','signAndBroadcast',receipt,{...spent,sent_atomic:'1'},'pending');
await check('unconfirmed','transfer',receipt,{...spent,confirmed:false},'pending');
const conflict = {confirmed:false,verdict:false,conflicting:true,inputs:1,sent_atomic:'125000000'};
await check('other payment is final','transfer',receipt,conflict,'refused',{reads:1});
await check('unknown payment','transfer',receipt,{...conflict,verdict:null},'pending');
await check('different debit','transfer',receipt,{...conflict,sent_atomic:'1'},'pending');
await check('different count','transfer',receipt,{...conflict,inputs:2},'pending');
await check('partial status','transfer',receipt,{...conflict,conflicting:false},'pending');
await check('contradictory status','transfer',receipt,{...spent,conflicting:true},'pending');
await check('stale conflict','transfer',receipt,conflict,'none',{switchNet:true});
await check('missing status','transfer',receipt,null,'pending');
await check('queued','transfer',{ok:true,queued:true,status:'settling',id:'ab'.repeat(8)},null,'observed',{site:true});
await check('network switch','transfer',receipt,spent,'none',{switchNet:true});
for (const kind of ['declined','wallet_page']) await check(kind,'nativeSwap',{kind},null,'none');
for (const kind of ['cashout','private_deposit']) await check(kind,'nativeSwap',{kind},null,'observed');
const deposit = {kind:'deposit',swap};
await check('matching deposit','nativeSwap',deposit,credit,'landed');
for(const [field,value] of Object.entries({credit_final:false,swap_id:'order-B',asset:'OTHER',
    mint_height:0,usdm_out:2,credit_atomic:'124999999',then_pay:{asset:'OTHER'},reclaim:{},redeem:{}})) {
  await check(field,'nativeSwap',deposit,{...credit,[field]:value},'pending');
}
await check('different final amount','nativeSwap',deposit,{...credit,usdm_out:2,credit_atomic:'200000000'},'pending');
await check('second leg required','nativeSwap',{kind:'deposit',swap:{...swap,then_pay:{asset:'OTHER'}}},
  credit,'observed',{to:'OTHER'});
await check('payment observers share the live read','transfer',receipt,spent,'landed',{concurrent:true,reads:1});
await check('send read expires and later receipt lands','transfer',receipt,spent,'landed',{hold:25000,next:31500,reads:2});
await check('deposit before expiry','nativeSwap',deposit,credit,'landed',{at:179999,reads:1});
await check('deposit expiry without another read','nativeSwap',deposit,null,'observed',
  {next:180000,reads:1,message:/Credit unverified/});
await check('suspended wallet resumes past expiry','nativeSwap',deposit,credit,'observed',
  {at:180001,reads:0,message:/Credit unverified/});
await check('deposit read never returned before expiry','nativeSwap',deposit,credit,'observed',
  {at:179500,hold:500,reads:1,message:/Credit unverified/});
await check('mint receipt arrives on next poll','nativeSwap',deposit,credit,'landed',
  {hold:25000,next:31500,reads:2});
console.log({count,failures});
assert.equal(failures.length,0);
