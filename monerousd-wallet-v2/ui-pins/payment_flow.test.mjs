// Browser-only regression. Exercise the shipped driver against synthetic, deliberately incomplete replies.
// No real wallet, node or release evidence is used or produced.
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
const here = path.dirname(fileURLToPath(import.meta.url));
let playwright=process.env.UI_PIN_PLAYWRIGHT;
for (let dir=here; !playwright && dir!==path.dirname(dir); dir=path.dirname(dir)) {
  const candidate=path.join(dir,'monerousd-ide/node_modules/playwright-core');
  if (existsSync(candidate)) playwright=candidate;
}
assert.ok(playwright,'Set UI_PIN_PLAYWRIGHT or install the IDE browser dependencies.');
const from = 'test-sender-'.padEnd(80, 'a'), to = 'test-recipient-'.padEnd(80, 'b');

async function drive(flow, fault = '', viewport) {
  const receive = flow === 'live_receive_final';
  const merchant = flow === 'live_pos_charge';
  const token = flow === 'live_send_asset';
  const maxSat = flow === 'live_send_sat_any';
  const sat = flow === 'live_send_sat' || maxSat;
  const pieces = maxSat ? 2 : 1;
  const pot = flow === 'live_pot_buy';
  const order = {spend_atomic:'100000001',sat_atomic:'33333333',fee_atomic:'100000',floor:'3000000',
    input_atomic:'3000000000',change_atomic:'2899899999'};
  const outputs = {sat_cm:'ab'.repeat(32),change_cm:'cd'.repeat(32)};
  const asset = token || sat;
  const tag = sat || pot ? '5341540000000000' + '0'.repeat(32) : '544f4b0000000000' + '1'.repeat(32);
  const principal = maxSat ? 350000 : sat ? 50000 : 125000000;
  let held = sat ? 350000 : 300000000;
  const nonce = 'cf'.repeat(16);
  const requests = [];
  let site;
  if (sat || pot) {
    // The live harness supplies a per-run site host. Serve this single logo
    // locally and keep the driver's rejection of any other origin intact.
    const logo = readFileSync(path.resolve(here, '../dist/assets/coins/SAT.png'));
    site = createServer((req, res) => {
      requests.push(req.method + ' ' + req.url);
      if (req.method !== 'GET' || req.url !== '/api/token-logo/SAT') return res.writeHead(404).end();
      res.writeHead(200, { 'Content-Type': 'image/png' }).end(logo);
    });
    site.listen(0, '127.0.0.1');
    await once(site, 'listening');
    site.unref();
  }
  const sent = [];
  let fee = 0, since = 0;
  const child = spawn(process.execPath, [path.join(here, 'driver.mjs')], {
    cwd: here, env: { ...process.env, UI_PIN_FLOW: flow, UI_PIN_VALUE_MOVING: 'wallet_send,wallet_send_asset,wallet_send_sat,wallet_pot_buy',
      UI_PIN_PLAYWRIGHT:playwright, UI_PIN_DIST: path.resolve(here, '../dist'), UI_PIN_ARGS: JSON.stringify({ viewport, amount: token ? 1.25 : 3, to, amount2: 5, sat: 0.0005,
        sym: token ? 'asset 544f4b…' : undefined, pot_usdm: pot ? '1.00000001' : undefined,
        node_site: site ? 'http://127.0.0.1:' + site.address().port : undefined,
        asset_terms: asset ? { tag, opening: held, cash: 3000000000, fee: 200000*pieces + Number(fault==='different fee'), pieces } : undefined,
        fee_atomic: fault === 'unexpected fee' ? 100001 : 100000, wait_ms: 8500 }) }, stdio: ['pipe', 'pipe', 'inherit'], timeout: 28000
  });
  const closed = once(child, 'close').finally(() => site?.close());
  const lines = createInterface({ input: child.stdout });
  let balance = 0, result, num = 0, homeFinal = false;
  for await (const line of lines) {
    const msg = JSON.parse(line);
    if (msg.t === 'result') { result = msg; continue; }
    if (msg.t === 'emit' && msg.step?.ok && msg.step.name.startsWith('the payment reads FINAL on home')) homeFinal = true;
    if (homeFinal && fault==='extra unit') balance=300000000;
    if (msg.t === 'emit' && msg.address) balance = receive || merchant ? 300000000 : 3000000000;
    if (msg.t === 'emit' && msg.address && fault==='extra unit') balance++;
    if (msg.t === 'emit' && msg.address && fault==='short opening') balance--;
    if (pot && fault==='late change' && msg.t==='emit' && msg.step?.ok &&
        msg.step.name.includes('exact fee reconcile')) balance++;
    if (msg.t !== 'invoke') continue;
    let answer;
    switch (msg.cmd) {
      case 'wallet_saved': answer = { saved: false, wallets: [] }; break;
      case 'wallet_generate': answer = { seed: 'synthetic'.repeat(2) }; break;
      case 'wallet_address': answer = { address: receive ? to : from }; break;
      case 'wallet_interface_fees_cmd': answer = { pos_bps: 50, owed_atomic: String(fee), owed_since: since }; break;
      case 'wallet_pos_charge':
        answer = { charge_id: nonce, nonce, address: from, amount_usdm: 3, amount_atomic: 300000000,
          sig: 'synthetic', expiry_ms: Date.now() + 120000, since_height: 2 };
        break;
      case 'wallet_await_charge':
        assert.equal(msg.args.nonceHex, nonce);
        assert.equal(msg.args.amountAtomic, 300000000);
        if (balance) fee = fault === 'no fee' ? 0 : fault === 'duplicate fee' ? fee + 1500000 : 1500000;
        if (fee) since = since && fault === 'week reset' ? since + 1 : 123;
        answer = { amount_atomic: 300000000, received_atomic: balance, paid: !!balance, final: !!balance, authorized: false };
        break;
      case 'wallet_repayment_pot':
        answer = pot ? {pot_sat:2,floor_usdm_per_sat:3,pot_sat_atomic:'200000000',floor:'3000000',
          scale:1000000,fee_atomic:'100000',...(msg.args?.spendAtomic ? order : {})} : {};
        if (fault==='inventory changed' && msg.args?.spendAtomic) answer.pot_sat_atomic='199999999';
        break;
      case 'wallet_defi_book':
        answer = pot ? {coin:'BTC',coin_decimals:8,coin_held_atomic:'100000000',
          coin_held:1,sat_held:num ? held/1e8 : 0,sat_held_atomic:String(num ? held : 0)} : {};
        break;
      case 'wallet_pot_buy':
        assert.ok(pot);
        assert.equal(++num,1);
        assert.equal(msg.args.spendAtomic,order.spend_atomic);
        assert.equal(msg.args.feeAtomic,order.fee_atomic);
        assert.equal(msg.args.inputAtomic,String(balance));
        balance -= Number(order.spend_atomic) + Number(order.fee_atomic);
        assert.equal(String(balance),msg.args.changeAtomic);
        held = Number(order.sat_atomic);
        answer = {...order,...outputs,relayed:true,sat:held/1e8};
        if (fault==='refused relay') answer.status='REFUSED';
        break;
      case 'wallet_balance':
        answer = { atomic: balance, usdm: balance / 1e8, balance_verified: true, verdict: 'verified', verdict_reason:'',
          // Home refuses a partial read itself. Also test a change between the screen and the independent read.
          final_atomic: (fault === 'partial credit' && balance && (merchant || homeFinal)) ? balance - 1 : balance, pending_atomic: 0,
          settling_atomic: 0, confirming_atomic: 0, pending_change_atomic: 0, pending_change_usdm: 0,
          settling_usdm: 0, pending_usdm: 0, assets: asset && balance ? { [tag]: held / 1e8 } : {},
          assets_atomic: asset && balance ? { [tag]: held } : {}, max_send_atomic: asset && balance ? { [tag]: held } : {},
          ...(sat ? {spendable_sat_atomic: String(balance ? held : 0)} : {}),
          asset_send_fee_usdm: 0.002 };
        if (pot && num) {
          const r = msg.args?.potReceipt;
          const final = r?.sat_cm === outputs.sat_cm && r.change_cm === outputs.change_cm &&
            r.sat_atomic === order.sat_atomic && r.change_atomic === order.change_atomic;
          const spendable = fault === 'unavailable SAT' && !r ? held-1 : held;
          Object.assign(answer,{pot_outputs_final:final, asset_units:{[tag]:'SAT'}, assets_atomic:{[tag]:held},
            max_send_atomic:{[tag]:spendable}, spendable_sat_atomic:String(spendable)});
        }
        break;
      case 'wallet_sat_status': answer = sat || pot ? { sat_tag_hex: tag } : {}; break;
      case 'wallet_support_fee':
        answer = fault==='unverified support' ? {on:true,bps:10,ok:false} :
          {on:fault==='unexpected support',bps:10};
        break;
      case 'wallet_asset_send_quote':
        if (!asset) {
          assert.equal(msg.args.assetTagHex, 'USDM');
          answer = {asset: 'USDM', atomic: msg.args.atomic, pieces: 1, max_fee_atomic: 100000};
          break;
        }
        assert.equal(msg.args.assetTagHex, sat ? 'SAT' : tag);
        assert.equal(msg.args.atomic, principal);
        answer = { asset: msg.args.assetTagHex, atomic: principal, pieces, max_fee_atomic: 200000*pieces };
        break;
      case 'wallet_send_sat':
      case 'wallet_send_asset':
        num++;
        assert.equal(msg.args.to, to);
        assert.equal(msg.cmd, sat ? 'wallet_send_sat' : 'wallet_send_asset');
        if (sat) assert.equal(msg.args.amountSat, principal / 1e8);
        else {
          assert.equal(msg.args.assetTagHex, tag);
          assert.equal(msg.args.atomic, principal);
        }
        assert.equal(msg.args.maxFeeAtomic, 200000*pieces);
        held -= principal;
        balance -= msg.args.maxFeeAtomic;
        if (fault === 'wrong change') held++;
        if (fault === 'wrong fee debit') balance++;
        answer = { verdict: 'PUBLISHED', atomic: principal, recipient_cm: 'ab'.repeat(32) };
        if (maxSat) Object.assign(answer,{pieces,recipient_cms:[(fault==='repeated output'?'ab':'cd').repeat(32),answer.recipient_cm]});
        if (fault === 'wrong amount') answer.atomic--;
        break;
      case 'wallet_send': {
        num++;
        if (fault === 'refused') {
          child.stdin.write(JSON.stringify({ id: msg.id, ok: false, value: 'Payment could not be submitted' }) + '\n');
          continue;
        }
        const amount = msg.args.amountUsdm;
        const fee = 100000;
        assert.equal(msg.args.maxFeeAtomic, fee);
        assert.equal(msg.args.supportFeeAtomic, 0);
        balance -= amount * 1e8 + fee;
        const change_usdm = balance / 1e8;
        if (fault === 'wrong debit') balance++;
        const units = Math.round(amount * 1e8);
        sent.push({kind:'sent',direction:'out',status:'confirmed',amount:units,amount_atomic:String(units),usdm:amount,
          to:fault === 'wrong recipient label' ? 'other' : to.slice(0,8)+'…'+to.slice(-6),
          network_fee_atomic:String(fault === 'wrong history fee' ? fee+1 : fee)});
        answer = { status: 'pending', tx_hash: '31'.repeat(32), sent_usdm: amount, inputs: 1, fee_usdm: fee / 1e8, change_usdm,
          recipient_cm: (num === 1 ? 'ab' : 'bc').repeat(32), nullifier_hex: (num === 1 ? '12' : '23').repeat(32) };
        break;
      }
      case 'wallet_activity': {
        const activity = receive && balance && fault !== 'missing history'
          ? [{kind:'received',direction:'in',status:'confirmed',settled:true,spent:false,
              amount_atomic:String(balance),usdm:balance/1e8}]
          : sent;
        answer = {count:activity.length,activity};
        break;
      }
      case 'wallet_send_status':
        answer = { confirmed:true, verdict:true, inputs:1,
          sent_atomic:msg.args.nullifierHex === '23'.repeat(32) ? '500000000' : '300000000' };
        break;
      case 'wallet_auto_opsec': answer = { on: true }; break;
      default: answer = {};
    }
    if (child.stdin.writable) child.stdin.write(JSON.stringify({ id: msg.id, ok: true, value: answer }) + '\n');
  }
  await closed;
  // The payment can be refused or the view can close before the logo loads.
  // Every request that actually reached this process must be for that logo.
  if (sat || pot) assert.deepEqual(requests.filter(req => req !== 'GET /api/token-logo/SAT'), []);
  assert.ok(result, flow + ' did not return a verdict');
  const failed = result.steps.filter(s => !s.ok).map(s => [s.name, String(s.detail).slice(0, 100)]);
  console.log(flow, fault || 'valid', result.ok, failed);
  if (pot) {
    const outcomes=result.steps.filter(s=>s.name.startsWith('outcome wallet_pot_buy '));
    if (!fault) {
      assert.deepEqual(outcomes.map(s=>s.name.split(' ').at(-1)).sort(),['credit','debit','fees','final']);
      assert.ok(outcomes.every(s=>s.ok===true));
    } else {
      assert.ok(!outcomes.some(s=>s.ok===true),'an incomplete wallet purchase supplied a positive outcome');
    }
    if (fault==='refused relay') {
      assert.equal(num,1);
      assert.equal(result.ok,false);
      assert.ok(failed.some(([name])=>name.includes('the purchase is sent to custody')));
      return;
    }
    if (fault==='inventory changed') {
      assert.equal(num,0);
      assert.equal(result.ok,false);
      assert.ok(failed.some(([name])=>name.includes('funding note')));
      return;
    }
    assert.equal(result.pot_available_atomic,'200000000');
    assert.equal(num,1);
    assert.equal(result.ok,!fault);
    assert.equal(result.pot_settled,!fault);
    for (const key of Object.keys(order)) assert.equal(result['pot_'+key],order[key]);
    assert.equal(result.steps.filter(s=>s.ok && s.name.includes('exact fee reconcile')).length,1);
    assert.equal(result.steps.filter(s=>s.ok && s.name.includes('no repeat draft')).length,1);
    assert.equal(result.steps.filter(s=>s.ok && s.name.includes('Home shows the exact final USDm change')).length,
      fault==='late change'?0:1);
    if (fault) assert.ok(failed.some(([name])=>name.includes('Send shows the exact SAT')));
    return;
  }
  if (asset) {
    if(maxSat) {
      assert.equal(num,fault==='different fee'?0:1);
      assert.equal(result.ok,!fault);
      assert.equal(result.debit_verified,!fault);
      if(!fault) assert.equal(result.max,0.0035);
      if(fault==='different fee') assert.ok(failed.some(([s])=>s.includes('Max')));
      if(fault==='wrong fee debit') assert.ok(failed.some(([s])=>s.includes('exact asset change')));
      if(fault==='repeated output') assert.ok(failed.some(([s])=>s.includes('both notes')));
      return;
    }
    assert.equal(result.steps.filter(s=>s.ok && s.name==='the full recipient matches the intended asset payment').length,1);
    assert.equal(num, fault === 'different fee' ? 0 : 1);
    assert.equal(result.ok, !fault);
    assert.equal(result.debit_verified, !fault);
    if (fault === 'wrong amount') assert.ok(failed.some(([name]) => name.includes('token goes out')));
    if (fault === 'different fee') assert.ok(failed.some(([name]) => name.includes('fee matches')));
    if (fault === 'wrong change' || fault === 'wrong fee debit') assert.ok(failed.some(([name]) => name.includes('exact asset change')));
    return;
  }
  if (['unexpected fee','unexpected support','unverified support'].includes(fault)) {
    assert.equal(num, 0, 'the driver must stop before it authorizes an unexpected charge');
    assert.equal(result.ok, false);
    assert.ok(failed.some(([name]) => name.includes('Send opens one confirmation')));
    return;
  }
  if (fault) {
    assert.equal(result.ok, false);
    if (fault==='short opening') {
      assert.equal(num,0);
      assert.ok(failed.some(([name])=>name.includes('whole 30 USDm credit')));
      return;
    }
    if (fault==='extra unit') {
      assert.ok(failed.some(([name])=>name.includes('payment shows on home')));
      assert.equal(homeFinal,false);
      return;
    }
    if (fault==='missing history') {
      assert.ok(failed.some(([name])=>name.includes('Activity shows every exact final unspent payment')));
      return;
    }
    const expected = merchant ? 'one merchant fee' : fault === 'refused' ? 'payment is broadcast' : receive ? 'independently verifies the exact' : 'exact debit';
    assert.ok(failed.some(([name]) => name.includes(expected)));
  } else {
    assert.equal(result.ok, true);
    if (merchant) assert.equal(result.merchant_fee_verified, true);
    else if (receive) {
      assert.equal(result.credit_verified,true);
      assert.equal(result.steps.filter(s=>s.ok && s.name.includes('Send shows the exact received USDm')).length,1);
    }
    else {
      assert.equal(result.debits_verified, flow === 'live_send_change' ? 2 : 1);
      if (['live_send','live_send_change'].includes(flow)) assert.equal(result.steps.filter(s=>s.ok && s.name.includes('recipient label and network fee')).length,1);
      if (flow === 'live_send_change') assert.equal(result.steps.filter(s => s.ok &&
        s.name.includes('USDm request replaces the previous draft')).length, 1);
      for (const label of ['distinct receipt received','spent input is confirmed','reported change matches the debit',
                           'fee and recipient match the request','exact final change is verified',
                           'Activity records the charged network fee','Send shows the exact spendable change']) {
        assert.equal(result.steps.filter(s => s.ok && s.name.endsWith(label)).length, result.debits_verified);
      }
    }
  }
}
if (process.argv.includes('--pot')) {
  await Promise.all([drive('live_pot_buy'),drive('live_pot_buy','unavailable SAT'),
    drive('live_pot_buy','inventory changed'),drive('live_pot_buy','late change')]);
  await drive('live_pot_buy','refused relay');
  process.exit(0);
}
if (process.argv.includes('--sat-max')) {
  await Promise.all([drive('live_send_sat_any'),drive('live_send_sat_any','different fee')]);
  await Promise.all([drive('live_send_sat_any','wrong fee debit'),drive('live_send_sat_any','repeated output')]);
  process.exit(0);
}
if (process.argv.includes('--sat')) {
  await Promise.all([drive('live_send_sat'), drive('live_send_sat', 'different fee')]);
  await drive('live_send_sat', 'wrong fee debit');
  process.exit(0);
}
if (process.argv.includes('--asset')) {
  await Promise.all([drive('live_send_asset'), drive('live_send_asset', 'wrong amount')]);
  await drive('live_send_asset', 'different fee');
  await Promise.all([drive('live_send_asset', 'wrong change'), drive('live_send_asset', 'wrong fee debit')]);
  process.exit(0);
}
if (process.argv.includes('--merchant')) {
  await drive('live_pos_charge');
  await drive('live_pos_charge', '', 'phone');
  await drive('live_pos_charge', 'week reset');
  await drive('live_pos_charge', 'no fee');
  await drive('live_pos_charge', 'duplicate fee');
  await drive('live_pos_charge', 'partial credit');
  process.exit(0);
}
if (process.argv.includes('--extra-unit')) {
  await drive('live_receive_final','extra unit');
  process.exit(0);
}
if (process.argv.includes('--receiver')) {
  await Promise.all([drive('live_receive_final'),drive('live_receive_final','partial credit'),
    drive('live_receive_final','extra unit'),drive('live_receive_final','missing history')]);
  process.exit(0);
}
if (process.argv.includes('--opening')) {
  await Promise.all([drive('live_send_change'),drive('live_send','short opening')]);
  process.exit(0);
}
if (process.argv.includes('--sender')) {
  await drive('live_send');
  await drive('live_send_change');
  await drive('live_send','wrong debit');
  await drive('live_send','wrong history fee');
  await drive('live_send','wrong recipient label');
  process.exit(0);
}
if (process.argv.includes('--confirmation')) {
  // A payer expecting only the network fee must also reject an extra
  // weekly charge or an unavailable preference before invoking Send.
  await Promise.all([drive('live_send'),drive('live_send','unexpected fee'),
    drive('live_send','unexpected support'),drive('live_send','unverified support')]);
  process.exit(0);
}
if (process.argv.includes('--refusal')) {
  await drive('live_send', 'refused');
  process.exit(0);
}
await Promise.all([drive('live_send'), drive('live_receive_final')]);
await drive('live_send_change');
await Promise.all([drive('live_send', 'wrong debit'), drive('live_receive_final', 'partial credit')]);
