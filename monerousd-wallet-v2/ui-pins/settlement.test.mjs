import assert from 'node:assert/strict';
import { test } from 'node:test';
import { stakeCash, cashSpendableShown, assetSpendableShown } from './settlement.mjs';
{
  const tag = '54'.repeat(24);
  const view = {visible:true, asset:'tag:' + tag, tag, ticker:'T', line:'Spendable 1.00000001 T', draft:'', to:'', listed:true};
  assert.ok(assetSpendableShown(view, tag, 'T', 100000001));
  for (const change of [{line:'Spendable 1 T'}, {tag:''}, {asset:'SAT'}, {visible:false}, {draft:'1'}, {to:'old'}, {max:'1'}])
    assert.equal(assetSpendableShown({...view, ...change}, tag, 'T', 100000001), false);
  const empty = {...view, tag:'', asset:'USDM', ticker:'USDm', listed:false, line:'Spendable 1 USDm'};
  assert.ok(assetSpendableShown(empty, tag, 'T', 0));
  assert.equal(assetSpendableShown({...empty, listed:true}, tag, 'T', 0), false);
  assert.equal(assetSpendableShown(empty, undefined, 'SAT', 0), false);
  assert.ok(assetSpendableShown({...empty, asset:'SAT', ticker:'SAT', line:'Spendable 0 SAT'}, undefined, 'SAT', 0));
}
import { assetPublication, finalCash, paymentConfirmation, paymentDebit, nativeSpendable, nativeTransfer, merchantReceipt, mintedOrders } from './settlement.mjs';
import { etherCredit, bitcoinHolding, moneroHolding, recoveredSat, carryOpening, carryDebit } from './settlement.mjs';

test('auto carry reconciles replacement consumption, spendable SAT change and final cash fee', () => {
  const tag = 'ab'.repeat(24);
  const terms = {tag, principal:1000000, fee:200000, cash:100000000};
  const balance = (cash, sat, recovered) => ({
    balance_verified:true, verdict:'verified', atomic:cash, final_atomic:cash,
    pending_atomic:0, settling_atomic:0, confirming_atomic:0, pending_change_atomic:0,
    asset_units:{[tag]:'SAT'}, assets_atomic:{[tag]:sat}, max_send_atomic:{[tag]:sat},
    final_carry_atomic:recovered ? {[tag]:recovered} : {},
  });
  const before = balance(terms.cash, 3000000, 2000000);
  const after = balance(terms.cash - terms.fee, 2000000, 0);
  const t = carryOpening(before, terms, '0.01');
  assert.deepEqual(t, {...terms, opening:3000000, recovered:2000000, pieces:1});
  for (const patch of [{principal:1}, {fee:0}, {fee:terms.cash+1}, {fee:0.5}, {tag:'ef'.repeat(24)}, {cash:1}]) {
    assert.equal(carryOpening(before, {...terms,...patch}, '0.01'), null);
  }
  for (const patch of [{max_send_atomic:{}}, {balance_verified:false}, {final_carry_atomic:null},
    {asset_units:{[tag]:'token'}}, {final_carry_atomic:{[tag]:999999}}, {final_atomic:0}]) {
    assert.equal(carryOpening({...before,...patch}, terms, '0.01'), null);
  }
  assert.equal(carryDebit(after, t), true);
  assert.equal(carryDebit({...after, final_carry_atomic:{[tag]:1000000}}, t), true);
  for (const patch of [{atomic:terms.cash}, {final_atomic:0}, {pending_atomic:1}, {assets_atomic:{[tag]:1999999}},
    {max_send_atomic:{}}, {final_carry_atomic:null}, {final_carry_atomic:[]}, {final_carry_atomic:undefined},
    ...[2000000,1000001,-1,'0',null].map(value => ({final_carry_atomic:{[tag]:value}}))]) {
    assert.equal(carryDebit({...after,...patch}, t), false);
  }
  const exact = carryOpening(balance(terms.cash, terms.principal, terms.principal), terms, '0.01');
  const empty = {...after, assets_atomic:{}, max_send_atomic:{}};
  assert.equal(carryDebit(empty, exact), true);
  assert.equal(carryDebit({...empty, assets_atomic:null}, exact), false);
});

test('SAT recovery requires final replacement notes covering the payment', () => {
  const tag = 'ab'.repeat(24);
  const b = {asset_units:{[tag]:'SAT'}, assets_atomic:{[tag]:5000000}};
  const passes = credits => recoveredSat({...b, final_carry_atomic:credits}, '0.01');
  assert.ok(passes({[tag]:1000000}));
  for (const stale of [undefined, null, {}, {other:5000000}, {[tag]:999999}, {[tag]:5000001}, {[tag]:'1000000'}]) {
    assert.equal(passes(stale), false);
  }
  assert.equal(recoveredSat({...b, final_carry_atomic:{[tag]:1000000}}, '0.010000001'), false);
});

test('Monero paired wallets show locked credit, unlocked credit and exact change after the fee', () => {
  const change = 1000000000000 - 300000000000 - 36400000;
  for (const [units, locked] of [[1000000000000,false], [300000000000,true], [300000000000,false], [change,false]]) {
    const amount = units / 1e12;
    const h = {coin:'XMR', receive_address:'mine', atomic_unit:'1000000000000', xmr:amount,
      spendable_atomic:String(locked ? 0 : units), spendable_xmr:locked ? 0 : amount, arriving_xmr:locked ? amount : 0};
    const text = amount.toLocaleString('de-DE', {maximumFractionDigits:12}) + ' XMR';
    const sub = locked ? text + ' unlocking — Monero spends it after 10 confirmations' : 'On Monero, held by the keys of your 24 words';
    const check = (patch, a = text, s = sub) => moneroHolding({...h,...patch}, 'mine', units, locked, a, s, 'de-DE');
    assert.ok(check({}));
    for (const bad of [{coin:'BTC'}, {receive_address:'another'}, {atomic_unit:'100000000'},
        {spendable_atomic:String(locked ? units : units - 1)}, {xmr:amount + 1e-12}, {arriving_xmr:locked ? 0 : amount}]) {
      assert.equal(check(bad), false);
    }
    assert.equal(check({}, '0 XMR'), false);
    assert.equal(check({}, text, 'submitted'), false);
  }
});

test('Bitcoin holdings distinguish an arriving payment from confirmed change and credit', () => {
  for (const [amount, pending] of [[400000, true], [400000, false], [599692, false], [1000000, false]]) {
    const value = pending ? 0 : amount;
    const row = {coin:'BTC', btc:amount / 1e8, sats:amount, atomic_unit:'100000000', arriving_sats:amount - value,
      spendable_btc:value / 1e8, spendable_sats:value, spendable_atomic:String(value)};
    const text = String(amount / 1e8) + ' BTC';
    const sub = pending ? text + ' arriving — spendable at its first Bitcoin confirmation' : 'On Bitcoin, held by the keys of your 24 words';
    assert.ok(bitcoinHolding(row, amount, pending, text, sub));
    assert.ok(!bitcoinHolding(row, amount, !pending, text, sub));
    assert.ok(!bitcoinHolding(row, amount, pending, text, 'Reading your source'));
    for (const patch of [{coin:'ETH'}, {spendable_atomic:String(value + 1)}, {sats:amount - 1}, {arriving_sats:1}]) {
      assert.ok(!bitcoinHolding({...row, ...patch}, amount, pending, text, sub));
    }
  }
});

test('Ether credit requires one address, the exact wei and the visible arrival state', () => {
  const address = '0x' + 'aB'.repeat(20);
  const h = { coin: 'ETH', receive_address: address, atomic_unit: '1000000000000000000', eth: 0.25,
    spendable_atomic: '0', spendable_eth: 0, arriving_eth: 0.25, outgoing_pending: false };
  const final = { ...h, spendable_atomic: '250000000000000000', spendable_eth: 0.25, arriving_eth: 0 };
  const testState = (holding, pending, amount = '0.25 ETH', status = pending
    ? '0.25 ETH arriving — spendable once Ethereum finalizes it' : 'On Ethereum, held by the key of your 24 words') =>
    etherCredit(holding, address, '0.25', pending, amount, status);
  assert.ok(testState(h, true));
  assert.ok(testState(final, false));
  assert.ok(!testState(h, false) && !testState(final, true));
  assert.ok(!testState({ ...h, spendable_atomic: '1' }, true));
  for (const patch of [{ spendable_atomic: '249999999999999999' }, { spendable_atomic: '250000000000000001' },
    { spendable_eth: 0 }, { coin: 'XMR' }, { receive_address: 'another' }, { outgoing_pending: true },
    { eth: 0.26 }, { atomic_unit: '1000000000' }, { arriving_eth: 0.01 }]) {
    assert.ok(!testState({ ...final, ...patch }, false));
  }
  assert.ok(!testState(final, false, '0.26 ETH'));
  assert.ok(!testState(final, false, '0.25 ETH', 'Reading your source…'));
  assert.ok(!testState(h, true, '0.25 ETH', '0.01 ETH arriving — spendable once Ethereum finalizes it'));
});

test('asset publication requires one exact request and one distinct receipt for each piece', () => {
  const to = 'synthetic-local-recipient', tag = '19'.repeat(24);
  const first = 'ab'.repeat(32), last = 'cd'.repeat(32);
  const request = { to, amountSat: 0.0035 };
  const reply = { verdict: 'PUBLISHED', atomic: 350000, pieces: 2, recipient_cms: [first, last], recipient_cm: last };
  const sat = { cmd: 'wallet_send_sat', request, reply };
  const expected = { to, amount: request.amountSat, pieces: 2 };
  assert.ok(assetPublication([sat], expected));
  assert.ok(!assetPublication([sat, sat], expected));
  for (const patch of [{ verdict: 'REJECTED' }, { atomic: 349999 }, { pieces: 1 }, { recipient_cm: first },
                       { recipient_cms: [last, last] }, { recipient_cms: [first] }, { recipient_cms: [null, last] }]) {
    assert.ok(!assetPublication([{ ...sat, reply: { ...reply, ...patch } }], expected));
  }
  const token = { cmd: 'wallet_send_asset', request: { to, atomic: 350000, assetTagHex: tag },
    reply: { verdict: 'PUBLISHED', atomic: 350000, recipient_cm: first } };
  assert.ok(assetPublication([token], { to, tag, amount: 0.0035 }));
  assert.ok(!assetPublication([token], expected));
  assert.ok(!assetPublication([token], { to, tag, amount: 0.00350001 }));
  assert.ok(!assetPublication([token], { to: to + 'x', tag, amount: 0.0035 }));
  assert.ok(!assetPublication([token], { to, tag: '21'.repeat(24), amount: 0.0035 }));
});

test('the review uses the exact atomic principal even when a Number loses the last digit', () => {
  const to='destination-only-for-this-test', amount=9007199254500011/1e8;
  const view={title:'Send $90,071,992.54500011',locale:'en-US',recipient:to,warned:true,
    detail:'90,071,992.54500011 USDm',rows:[
      {label:'You send',value:'$90,071,992.54500011'},
      {label:'Network fee',value:'$0.001'},
      {label:'Total',value:'$90,071,992.54600011'}]};
  const terms={amount,to,feeAtomic:100000};
  assert.equal(paymentConfirmation(view,terms),true);
  assert.equal(paymentConfirmation({...view,detail:'90,071,992.5450001 USDm'},terms),false);
});

test('the exact payment dialog precedes approval of each single-note send', () => {
  const terms = { amount: 3, feeAtomic: 100000, to: 'destination-only-for-this-test' };
  const view = { title: 'Send $3.00', warned: true, detail: '3 USDm', recipient:terms.to,
    rows: [{ label: 'You send', value: '$3.00' }, { label: 'Network fee', value: '$0.001' }, { label: 'Total', value: '$3.001' }] };
  assert.ok(paymentConfirmation(view, terms));
  for (const patch of [{ title: 'Send $4.00' }, { detail: '3 USDm to someone-else…' }, { warned: false },
    {recipient:terms.to+'x'}, {recipient:terms.to.slice(0,18)+'…'}, {recipient:null}, {recipient:''},
    { rows: view.rows.slice(0,2) }, { rows: [...view.rows, view.rows[1]] }, { rows: view.rows.toReversed() }]) {
    assert.equal(paymentConfirmation({ ...view, ...patch }, terms), false);
  }
  for (const [i, value] of ['$3.00000001', '$0.00100001', '$3.00100001'].entries()) {
    const altered = structuredClone(view);
    altered.rows[i].value = value;
    assert.equal(paymentConfirmation(altered, terms), false);
  }
  for (const feeAtomic of [0, -1, 100001, null, 0.01]) assert.equal(paymentConfirmation(view, { ...terms, feeAtomic }), false);
});

test('a native swap must mint each actual deposit once at the requested amount', () => {
  const coins = [{ sym: 'COIN', pool: true, decimals: 9 }];
  const pieces = [{ swap_id: 'one', txid: 'first', piece: 0.05 }, { swap_id: 'two', txid: 'second', piece: 0.05 }];
  const a = { cmd: 'wallet_coin_swap', request: { to: 'A', coin: 0.1 }, reply: { to: 'A', verdict: 'PUBLISHED', pieces } };
  const b = { cmd: 'wallet_coin_swap', request: { to: 'B', coin: 0.1 }, reply: { to: 'B', verdict: 'PUBLISHED', swap_id: 'third', txid: '3' } };
  const mint = (swap_id, coin_atomic) => ({ swap_id, asset: 'COIN', coin_atomic, deposit_atomic: coin_atomic, status: 'minted', mint_height: 101 });
  const history = [mint('one', 50000000), mint('two', 50000000), mint('third', 100000000)];
  const checked = (commands, rows) => mintedOrders(commands, 'COIN', ['A', 'B'], '0.1', coins, rows);
  assert.ok(checked([a, b], history));
  for (const patch of [{ status: 'refunded' }, { status: 'pending' }, { status: 'reclaimed' }, { asset: 'OTHER' },
    { swap_id: 'unrelated' }, { mint_height: 0 }, { coin_atomic: 49999999 }, { funded_txid: 'unrelated' }, { deposit_atomic: 49999999 }]) {
    assert.equal(checked([a, b], [{ ...history[0], ...patch }, ...history.slice(1)]), false);
  }
  assert.equal(checked([a, b], history.concat(history[0])), false);
  assert.equal(checked([a, a], history), false);
  assert.equal(checked([a], history), false);
  for (const patch of [{ txid: 'first' }, { txid: '' }, { swap_id: 'one' }, { verdict: 'queued' }, { to: 'C' }]) {
    assert.equal(checked([a, { ...b, reply: { ...b.reply, ...patch } }], history), false);
  }
  assert.equal(checked([a, b], null), false);
});

const cash = atomic => ({ atomic, final_atomic: atomic, pending_atomic: 0, settling_atomic: 0,
  confirming_atomic: 0, pending_change_atomic: 0, balance_verified: true, verdict: 'verified' });
test('one stake, exact debit, reward and final return',()=>{
  const entry={cmd:'wallet_stake',request:{amountUsdm:1.00000001,lockTier:0},
    reply:{published:true,principal_atomic:'100000001',reward_atomic:'0',fee_atomic:'0'}};
  const claim={cmd:'wallet_claim_stake_reward',reply:{requested:1,harvested:1,reward_atomic:'1',fee_atomic:'0'}};
  const exit={cmd:'wallet_unstake',reply:{requested:1,unstaked:1,principal_atomic:'100000001',pending_atomic:'0',reward_atomic:'2',fee_atomic:'0'}};
  const check=(rows,b,done=true)=>stakeCash(rows,1.00000001,200000000,b,done);
  assert.ok(check([entry],cash(99999999),false));
  assert.ok(!check([entry],cash(100000000),false));
  const rows=[entry,claim,exit], paid=cash(200000003);
  assert.ok(check(rows,paid));
  for(const change of [{pending_atomic:1},{final_atomic:200000002},{atomic:200000004}])assert.ok(!check(rows,{...paid,...change}));
  for(const [index,change] of [[0,{published:false}],[0,{fee_atomic:'1'}],[1,{requested:2}],
    [1,{reward_atomic:'01'}],[2,{fee_atomic:null}],[2,{principal_atomic:'100000000'}],[2,{pending_atomic:'1'}]]){
    const copy=structuredClone(rows);Object.assign(copy[index].reply,change);assert.ok(!check(copy,paid));
  }
  claim.reply={requested:0,harvested:0,reward_atomic:'0',fee_atomic:'0'};
  assert.ok(check(rows,cash(200000002)));
  assert.ok(!check([...rows,exit],cash(200000002)));
});
const receipt = { status: 'pending', tx_hash: 'ab'.repeat(32), sent_usdm: 3, inputs: 1, fee_usdm: 0.001, change_usdm: 26.999,
  recipient_cm: '12'.repeat(32), nullifier_hex: 'af'.repeat(32) };
const send = { request: { to: 'receiver', amountUsdm: 3, supportFeeAtomic: 0, maxFeeAtomic: 100000 }, reply: receipt };
const terms = { to: 'receiver', amount: 3, feeAtomic: 100000, before: 3000000000 };
const status = { confirmed: true, verdict: true, inputs:1, sent_atomic:'300000000' };
test('the signed sale credits exactly once and earns exactly one merchant fee', () => {
  const fees = (owed_atomic, owed_since = 123) => ({ pos_bps: 50, owed_atomic: String(owed_atomic), owed_since });
  const invoice = { amount_atomic: 250000000, nonce: 'a2'.repeat(16), charge_id: 'a2'.repeat(16) };
  const watch = { paid: true, authorized: false, final: true, amount_atomic: 250000000, received_atomic: 250000000 };
  const sale = { invoice, watch, before: fees(31), after: fees(1250031), repoll: fees(1250031), credit: cash(250000000),
    previewText:'Merchant fee $0.0125 · Net after weekly fee $2.4875',
    signed:'2.50', feeShown:'Merchant fee $0.0125 · billed weekly', status:'✓ Paid · 2.50 USDm · final · 1.2s' };
  assert.ok(merchantReceipt(sale));
  const first = {...sale, before: fees(0, 0), after: fees(1250000), repoll: fees(1250000)};
  assert.ok(merchantReceipt(first));
  for (const invalid of [
    {before: fees(0, 111)}, {after: fees(1250000, 0), repoll: fees(1250000, 0)},
    {repoll: fees(1250000, 124)}, {repoll: {...first.repoll, owed_since: undefined}},
    {after: fees(1250000, -1), repoll: fees(1250000, -1)},
  ]) assert.equal(merchantReceipt({...first, ...invalid}), false, 'weekly fee start must survive the repoll');
  assert.equal(merchantReceipt({...sale, after: fees(1250031, 124), repoll: fees(1250031, 124)}), false);
  for (const bad of [{signed:'2.51'}, {feeShown:'Merchant fee $0.01 · billed weekly'},
    {previewText:''}, {previewText:'Merchant fee $0.0125 · Net after weekly fee $2.49'},
    {previewText:'Merchant fee $0.01 · Net after weekly fee $2.4875'},
    {status:'✓ Paid · 2.51 USDm · final · 1.2s'}, {status:'Received · 2.50 USDm · settling'}]) {
    assert.equal(merchantReceipt({...sale,...bad}),false,'the merchant display must match the ledger');
  }
  const big = 9007199254740993n;
  assert.ok(merchantReceipt({ ...sale, before: fees(big), after: fees(big + 1250000n), repoll: fees(big + 1250000n) }));
  for (const value of [null, -1, 31, '031', '31.0', '3.1e1', '18446744073709551616']) {
    assert.equal(merchantReceipt({ ...sale, before: { pos_bps: 50, owed_atomic: value } }), false);
  }
  for (const update of [
    { watch: { ...watch, final: false } }, { watch: { ...watch, authorized: true } },
    { watch: { ...watch, received_atomic: 250000001 } }, { invoice: { ...invoice, charge_id: 'b4'.repeat(16) } },
    { before: null }, { after: fees(31) }, { after: fees(1250030) }, { repoll: fees(2500031) },
    { credit: cash(249999999) }, { credit: cash(250000001) }, { credit: { ...sale.credit, pending_atomic: 1 } }
  ]) assert.equal(merchantReceipt({ ...sale, ...update }), false);
});
const debit = (changes = {}, command = send, queue = []) =>
  paymentDebit({ ...terms, command, queue:{sends:queue}, status, balance: cash(2699900000), ...changes });

test('recipient must hold the exact spendable and final amount at once', () => {
  assert.ok(finalCash(cash(300000000), 300000000));
  assert.ok(finalCash({...cash(300000000),verdict_reason:''},300000000));
  assert.equal(finalCash({...cash(300000000),verdict_reason:'incomplete'},300000000),false);
  for (const patch of [{ error: 'failed' }, { ok: false }, { status: 'REFUSED' }, { queued: true },
      { queued: null }, { reason: 'refused' }, { atomic: 0 }, { atomic: 300000001 }, { final_atomic: 299999999 },
      { final_atomic: '300000000' }, { pending_atomic: 1 }, { settling_atomic: 1 }, { final_atomic: undefined },
      { pending_change_atomic: 1 }, { confirming_atomic: 1 }, { balance_verified: false }, { verdict: 'degraded' }]) {
    assert.equal(finalCash({ ...cash(300000000), ...patch }, 300000000), false);
  }
  assert.equal(finalCash({}, undefined), false);
});
test('Send must show the exact spendable remainder after clearing the paid draft', () => {
  const view={visible:true,asset:'USDM',draft:'',line:'Spendable 26.999 USDm'};
  assert.ok(cashSpendableShown(view,2699900000));
  assert.ok(cashSpendableShown({...view,line:'Spendable 0 USDm'},0));
  assert.ok(cashSpendableShown({...view,line:'Spendable 0.00000001 USDm'},1));
  for(const change of [{visible:false},{asset:'SAT'},{draft:'3'},{line:'Spendable 27.00 USDm'},
        {line:'Max 26.999 USDm'},{line:'Spendable 26.99900001 USDm'}]){
    assert.equal(cashSpendableShown({...view,...change},2699900000),false);
  }
});
test('a contradictory sender confirmation cannot prove a cash debit', () => {
  assert.equal(debit({status:{...status,status:'OK',queued:false,verdict_reason:''}}),2699900000);
  for(const patch of [{status:'REFUSED'},{status:'pending'},{status:null},{queued:true},{queued:null},
      {reason:'unverified'},{verdict_reason:'incomplete'},{verdict_reason:null}]) {
    const seen=[];
    assert.equal(debit({status:{...status,...patch},observe:fact=>seen.push(fact)}),null);
    assert.ok(!seen.includes('spent input is confirmed'));
  }
});
test('a broadcast, an incorrect fee, a different address or one missing atom cannot settle', () => {
  assert.equal(debit(), 2699900000);
  assert.equal(debit({}, {...send, request:{...send.request, supportFeeAtomic:1}}), null);
  assert.equal(debit({}, {...send, request:{...send.request, maxFeeAtomic:100001}}), null);
  for (const changes of [{ balance: cash(2699900001) }, { balance: cash(3000000000) }, { status: {} },
    { status: { confirmed: true, verdict: false } }, { amount: 4 }, { to: 'other' }, { before: NaN }]) {
    assert.equal(debit(changes), null);
  }
  for (const patch of [{ sent_usdm: 2 }, { fee_usdm: 0 }, { fee_usdm: 0.002 }, { inputs: 0 },
    { recipient_cm: '' }, { nullifier_hex: '00'.repeat(32) }, { status: 'failed' },
    { tx_hash: undefined }, { tx_hash: '00'.repeat(32) }, { tx_hash: 'ab'.repeat(31) }]) {
    assert.equal(debit({}, { ...send, reply: { ...receipt, ...patch } }), null);
  }
});
test('the payer sees only completed checks and a short change receipt cannot clear', () => {
  const seen = [];
  const observe = s => seen.push(s);
  for (const wrong of [26.99899999, 26.99900001, null, undefined, '26.999']) {
    assert.equal(debit({ observe },{ ...send, reply: { ...receipt, change_usdm: wrong } }),null);
  }
  seen.length = 0;
  assert.equal(debit({ observe, status:null }),null);
  assert.deepEqual(seen, ['fee and recipient match the request','reported change matches the debit','exact final change is verified']);
  seen.length = 0;
  assert.equal(debit({ observe, balance:cash(2699899999) }),null);
  assert.ok(seen.includes('spent input is confirmed'));
  assert.ok(!seen.includes('exact final change is verified'));
  seen.length = 0;
  assert.equal(debit({ observe, balance:{ ...cash(2699900000), balance_verified:false } }),null);
  assert.ok(!seen.includes('exact final change is verified'));
});
test('cash acknowledgment cannot also report an error', () => {
  for (const patch of [{ok:false},{error:'failed'},{queued:0},{queued:null}]) {
    assert.equal(debit({}, {...send,reply:{...receipt,...patch}}),null);
  }
});
test('sender confirmation identifies all inputs and exactly this principal', () => {
  for (const patch of [{inputs:2},{sent_atomic:'299999999'},{inputs:undefined,sent_atomic:undefined},
    {ok:false},{error:'lost'},{sent_atomic:300000000}]) {
    const observed=[];
    assert.equal(debit({status:{...status,...patch},observe:s=>observed.push(s)}),null);
    assert.ok(!observed.includes('spent input is confirmed'));
  }
});
test('queued sends require exactly their own completed receipt', () => {
  const id = 'a1'.repeat(8);
  const command = { ...send, reply: { ok:true, queued:true, status:'settling', id } };
  const record = { id, state: 'sent', to: 'receiver', atomic: 300000000, result: receipt,
    max_fee_atomic:100000, support_fee_atomic:0, admitted:{pieces:1,atomic:'300000000',fee_atomic:'100000'} };
  assert.equal(debit({}, {...command, reply:{...command.reply,id:'x'}}, [{...record,id:'x'}]), null);
  for (const patch of [{ok:false},{ok:undefined},{error:'failed'},{status:'failed'}]) {
    assert.equal(debit({}, {...command,reply:{...command.reply,...patch}}, [record]),null);
  }
  for (const patch of [{ok:false},{error:'failed'},{max_fee_atomic:99999},{support_fee_atomic:1},
      {admitted:null},{admitted:{...record.admitted,atomic:'299999999'}},
      {admitted:{...record.admitted,fee_atomic:'100001'}},{admitted:{...record.admitted,pieces:2}},
      {result:{...receipt,ok:false}}]) {
    assert.equal(debit({},command,[{...record,...patch}]),null);
  }
  assert.equal(debit({queue:{ok:false,sends:[record]}},command),null);
  assert.equal(debit({}, command, [{ ...record, result:{...receipt,queued:true} }]), null);
  for (const queue of [[], [{ ...record, id: 'b' }], [{ ...record, state: 'sending' }], [record, record],
    [{ ...record, to: 'other' }], [{ ...record, atomic: 1 }]]) {
    assert.equal(debit({}, command, queue), null);
  }
  assert.equal(debit({}, command, [record]), 2699900000);
});
test('change pays for the second payment and its independent fee', () => {
  const second = { request: { to: terms.to, amountUsdm: 5, supportFeeAtomic:0, maxFeeAtomic:100000 }, reply: { ...receipt, sent_usdm: 5, change_usdm: 21.998 } };
  const secondDebit = {before:debit(), amount:5, status:{...status,sent_atomic:'500000000'}};
  assert.equal(debit({ ...secondDebit, balance: cash(2199800000) }, second), 2199800000);
  assert.equal(debit({ ...secondDebit, balance: cash(2199900000) }, second), null);
  assert.equal(debit({ ...secondDebit, status, balance: cash(2199800000) }, second), null);
});
test('native swaps require spendable holdings on both sides and the correct coins', () => {
  const coin = (name, amount) => ({ coin: name, ['spendable_' + name.toLowerCase()]: amount,
    spendable_atomic: String(amount * 1e9), atomic_unit: '1000000000' });
  const source = coin('ETH', 5), destination = coin('SOL', 1);
  const route = { from: 'ETH', to: 'SOL', quantity: '0.1', source, destination,
    spent: coin('ETH', 4.9), received: coin('SOL', 2) };
  assert.ok(nativeTransfer(route));
  assert.equal(nativeTransfer({ ...route, spent: { ...route.spent, spendable_atomic: '4900000001' } }), false,
    'one missing atomic unit is not a complete debit');
  const large = { ...source, spendable_atomic: '5000000000000000000', atomic_unit: '1000000000000000000' };
  const short = { ...large, spendable_eth: 4.9, spendable_atomic: '4900000000000000001' };
  assert.equal(nativeTransfer({ ...route, source: large, spent: short }), false);
  assert.ok(nativeTransfer({ ...route, source: large, spent: { ...short, spendable_atomic: '4900000000000000000' } }));
  for (const patch of [{ spent: source }, { spent: coin('ETH', 4.99) }, { received: destination },
    { received: { ...destination, sol: 2, arriving_sol: 1 } }, { received: coin('XMR', 2) },
    { received: coin('SOL', NaN) }, { destination: null }, { spent: null }, { quantity: '0' }]) {
    assert.equal(nativeTransfer({ ...route, ...patch }), false);
  }
  assert.equal(nativeSpendable('ETH', { coin: 'ETH', eth: 5 }), null);
});
