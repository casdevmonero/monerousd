// Isolated browser driver with synthetic replies. No native confirmation or peer evidence.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createInterface } from 'node:readline';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { zcashReceive, zcashHolding, zcashPending, zcashReview, zcashChange, zcashCredit } from './settlement.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
let pkg = process.env.UI_PIN_PLAYWRIGHT;
for (let d = here; !pkg && d !== path.dirname(d); d = path.dirname(d)) {
  const p = path.join(d, 'monerousd-ide/node_modules/playwright-core');
  if (existsSync(p)) pkg = p;
}
const address = 'uregtest1' + 'a'.repeat(72), to = 'uregtest1' + 'b'.repeat(72);
const empty = {coin:'ZEC', receive_address:address, zec:0, spendable_zec:0, arriving_zec:0,
  spendable_atomic:'0', atomic_unit:'100000000', tip:100, scanned_height:100};
const funded = {...empty, zec:1, spendable_zec:1, spendable_atomic:'100000000', tip:110, scanned_height:110};
const quote = {send_atomic:'25000000', fee_atomic:'15000', send_usd:25, fee_usd:0.015};
const nonce = 'cd'.repeat(32);
const receipt = {verdict:'PUBLISHED', txid:'ab'.repeat(31)+'12', sent_atomic:'25000000', fee_atomic:'15000'};
const records = [{cmd:'wallet_zec_send_quote', request:{to,sendAtomic:'25000000'}, reply:quote},
  {cmd:'wallet_zec_send', request:{to,sendAtomic:'25000000',feeAtomic:'15000'}, reply:receipt}];
const held = (h, amount = '1 ZEC', sub = 'On Zcash, held by the key of your 24 words') =>
  zcashHolding(h, address, amount, sub, 'en-US');
assert.ok(zcashReceive(empty, address, 'zcash:' + address));
assert.equal(zcashReceive(empty, address, 'zcash:' + to), false);
assert.equal(zcashReceive(funded, address, 'zcash:' + address), false);
assert.ok(held(funded));
for (const change of [{receive_address:to}, {coin:'BTC'}, {zec:0}, {spendable_zec:0}, {spendable_atomic:'99999999'},
  {atomic_unit:'10000000'}, {scanned_height:109}, {tip:null}, {arriving_zec:1}, {outgoing_pending:true}]) {
  assert.equal(held({...funded, ...change}), false);
}
assert.equal(held(funded, '0.00000001 ZEC'), false);
assert.equal(held(funded, '1 ZEC', '1 ZEC arriving'), false);
const detail = '0.25 ZEC to ' + to + ' on Zcash';
const total = '0.25015 ZEC including the network fee';
const text = detail + '\nAt most 0.00015 ZEC\nMaximum debit\n' + total;
const rows = [{label:'You send',detail,value:'$25.00'},
  {label:'Zcash network fee',detail:'At most 0.00015 ZEC',value:'$0.02'},
  {label:'Maximum debit',detail:total,value:'$25.02'}];
const review = view => zcashReview(records.slice(0,1), to, '0.25', text,
  {unique:true, warned:true, title:'Send 0.25 ZEC', rows, ...view});
assert.ok(review({}));
for (const change of [{unique:false}, {warned:false}, {title:'Send 0.15 ZEC'},
  {rows:[rows[0], {...rows[1],value:'$0.01'},rows[2]]}, {rows:[rows[0],{...rows[1],detail:'At most 0.00014 ZEC'},rows[2]]},
  {rows:rows.slice(0,2)}, {rows:[...rows.slice(0,2), {...rows[2],value:'$25.01'}]},
  {rows:[...rows.slice(0,2), {...rows[2],detail:total.replace('0.25015','0.25014999')}]}]) {
  assert.equal(review(change), false);
}
const status = '0.25 ZEC submitted on Zcash · confirmation pending · ' + 'ab'.repeat(9) + '… · Maximum debit ' + total;
assert.ok(zcashPending(records,to,'0.25',status));
for (const patch of [{error:'incomplete'}, {ok:false}]) {
  assert.equal(zcashReceive({...empty,...patch},address,'zcash:'+address),false);
  assert.equal(held({...funded,...patch}),false);
  for (const index of [0,1]) {
    const bad = records.map((r,i)=>i === index ? {...r,reply:{...r.reply,...patch}} : r);
    assert.equal(zcashPending(bad,to,'0.25',status),false);
  }
}
for (const bad of [status.replace('0.25','0.35'), status.replace('ab','cd'), status.replace('confirmation pending','confirmed'),
  status.replace('0.25015','0.25014999'), status.replace(total,'')]) {
  assert.equal(zcashPending(records,to,'0.25',bad),false);
}

const changed = {...funded, zec:0.74985, spendable_zec:0.74985, spendable_atomic:'74985000', tip:120, scanned_height:120};
const sub = 'On Zcash, held by the key of your 24 words';
const view = {opening:['1 ZEC',sub,'en-US'],amount:'0.74985 ZEC',sub,available:'0.74985 ZEC',locale:'en-US'};
const observed = (h,display=view) => zcashChange(records,to,'0.25',funded,h,display);
assert.ok(observed(changed));
for (const bad of [{spendable_atomic:'74984999'}, {spendable_atomic:'75000000'}, {spendable_zec:1},
  {tip:110}, {scanned_height:119}, {arriving_zec:0.74985}, {outgoing_pending:true}, {receive_address:to}]) {
  assert.equal(observed({...changed,...bad}),false);
}
for (const bad of [{amount:'0.75 ZEC'},{available:'1 ZEC'},{sub:'Arriving'},{opening:['0 ZEC',sub,'en-US']}]) {
  assert.equal(observed(changed,{...view,...bad}),false);
}

const received={...funded,zec:0.25,spendable_zec:0.25,spendable_atomic:'25000000'};
const creditView={amount:'0.25 ZEC',available:'0.25 ZEC',sub,locale:'en-US'};
assert.ok(zcashCredit(empty,received,address,creditView));
for(const patch of [{spendable_atomic:'24999999'},{tip:100},{scanned_height:109},{queued:true},
    {status:'REFUSED'},{receive_address:to},{arriving_zec:0.25},{outgoing_pending:true}])
  assert.equal(zcashCredit(empty,{...received,...patch},address,creditView),false);
assert.equal(zcashCredit(funded,received,address,creditView),false);
assert.equal(zcashCredit({...empty,tip:0},received,address,creditView),false);
assert.equal(zcashCredit({...empty,scanned_height:99},received,address,creditView),false);
assert.equal(zcashCredit(empty,received,address,{...creditView,available:'0.24999999 ZEC'}),false);

async function browserFlow(short) {
  const peer=short==='receiver' || short==='wrong recipient';
  const child = spawn(process.execPath, [path.join(here, 'driver.mjs')], {
    cwd:here, env:{...process.env, UI_PIN_PLAYWRIGHT:pkg || 'playwright-core', UI_PIN_FLOW:'live_zec_holding',
      UI_PIN_BROWSER_WS:'', UI_PIN_PLANT:'', UI_PIN_VALUE_MOVING:'wallet_zec_send', UI_PIN_DIST:path.resolve(here,'../dist'),
      UI_PIN_ARGS:JSON.stringify({zec_to:to,zec_send:'0.25',zec_check_nonce:nonce,wait_ms:3000,zec_receiver:peer})},
    stdio:['pipe','pipe','inherit'],timeout:12000
  });
  const closed = once(child,'close');
  let fundedNow = false, fundedReads = 0, submissions = 0, quotes = 0, result, reported;
  const checks = [];
  for await (const line of createInterface({input:child.stdout})) {
    const m = JSON.parse(line);
    if (m.t === 'result') { result = m; continue; }
    if (m.t === 'emit' && m.zec_address) {
      assert.equal(m.zec_address,address);
      assert.equal(fundedNow,false);
      fundedNow = true;
    }
    if (m.t === 'emit' && 'zec_sent' in m) {
      reported = m.zec_sent;
      assert.ok(!line.includes(receipt.txid) && !line.includes(nonce));
      checks.push(m.zec_check);
    }
    if (m.t !== 'invoke') continue;
    let value = {};
    switch (m.cmd) {
      case 'wallet_saved': value = {saved:false,wallets:[]}; break;
      case 'wallet_generate': value = {seed:'synthetic browser data'}; break;
      case 'wallet_asset_price': value = {usd:100}; break;
      case 'wallet_qr_svg': value = '<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12"><rect width="12" height="12"/></svg>'; break;
      case 'wallet_zec_holding':
        if (fundedNow) fundedReads++;
        if (peer && fundedNow) {
          value=fundedReads===1 ? empty : short==='receiver' ? received : {...received,receive_address:to};
          break;
        }
        value = submissions ? changed : !fundedNow ? empty : short === 'on send' && fundedReads > 1 ?
          {...funded,receive_address:to} : short === true ? {...funded,spendable_atomic:'99999999'} : funded;
        break;
      case 'wallet_zec_send_quote': quotes++; assert.deepEqual(m.args,records[0].request); value = quote; break;
      case 'wallet_zec_send': submissions++; assert.deepEqual(m.args,records[1].request);
        value = short === 'conflict' ? {...receipt,ok:false} : receipt; break;
    }
    if (child.stdin.writable) child.stdin.write(JSON.stringify({id:m.id, ok:true, value}) + '\n');
  }
  assert.deepEqual(await closed,[0,null]);
  assert.ok(result, 'No synthetic browser verdict');
  const failed = result.steps.filter(s => !s.ok).map(s => s.name + ' ' + s.detail);
  if (peer) {
    assert.equal(result.ok,short==='receiver',JSON.stringify(failed));
    assert.equal(result.zec_credit,short==='receiver');
    assert.ok(fundedReads>=2 && !quotes && !submissions && !reported && !checks.length);
    console.log('PASS synthetic ZEC driver',short);
    return;
  }
  assert.equal(result.ok,!short, JSON.stringify(failed));
  assert.equal(fundedNow,true);
  if (short === 'conflict') {
    assert.equal(submissions,1);
    assert.equal(reported,false);
    assert.deepEqual(checks,[null]);
    assert.ok(failed.some(s=>s.includes('Zcash submission')));
    console.log('PASS contradictory reply produces no payee evidence');
    return;
  }
  assert.deepEqual(checks,short ? [] : [createHash('sha3-256').update(nonce+receipt.txid).digest('hex')]);
  if (short) {
    assert.equal(failed.length,1);
    assert.match(failed[0], /exactly 1 ZEC spendable/);
    if (short === 'on send') assert.match(failed[0], /same scanned address/);
  }
  assert.equal(quotes,short ? 0 : 1);
  assert.equal(submissions,short ? 0 : 1);
  assert.equal(reported,short ? undefined : true);
  if (!short) assert.ok(result.zec_change && result.steps.some(s => s.ok && s.name.includes('exact spendable change')));
  console.log('PASS synthetic ZEC driver', short === 'on send' ? 'changed address stopped before quote' :
    short ? 'one zatoshi short stopped before quote' : 'one pending submission, 74985000 zatoshis spendable on both screens');
}

await Promise.all([browserFlow(false),browserFlow('conflict')]);
await Promise.all([browserFlow(true),browserFlow('on send')]);
await Promise.all([browserFlow('receiver'),browserFlow('wrong recipient')]);
