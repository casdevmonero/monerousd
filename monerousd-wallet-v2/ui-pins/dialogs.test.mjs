// Synthetic click sequences for the browser observer, with no wallet backend.
import assert from 'node:assert/strict';
import test from 'node:test';
import { installDialogObserver } from './dialogs.mjs';

function driver() {
  const events = {};
  const old = globalThis.window;
  const mock = {addEventListener: (name, callback) => { events[name] = callback; }};
  globalThis.window = mock;
  try { installDialogObserver(); } finally {
    if (old === undefined) delete globalThis.window;
    else globalThis.window = old;
  }
  const click = (title, label, answer='yes') => {
    const dialog = {innerText:title,querySelector:id=>({innerText:id==='#confirmCostTitle'?title:'warning'})};
    const target = {innerText:label, closest:sel=>({
      '[role="dialog"]':dialog, '[data-confirm="yes"]':answer==='yes'?target:null,
      '[data-more]':answer==='more'?target:null,
    })[sel]};
    events.click({target});
  };
  return {
    first:()=>click('First, deposit SAT into the ETH pool','Deposit SAT'),
    second:(coin='ETH')=>click('Then, deposit Ether into the '+coin+' pool','Deposit '+coin),
    escape:()=>events.keydown({key:'Escape'}),
    cancel:()=>click('Cancel','Cancel','no'),
    more:()=>click('Details','More','more'),
    take:(cmd,coin='ETH')=>mock.__uiPinTakeReview(cmd,{coin}),
  };
}

const sat='wallet_earn_deposit', native='wallet_coin_earn', note='wallet_earn_deposit_coin';
test('neither leg is approved by the first press, Cancel, Escape, or another pool',()=>{
  for (const interrupt of [()=>{}, d=>d.cancel(), d=>d.escape(), d=>d.second('BTC')]) {
    const d=driver();
    d.first();
    interrupt(d);
    assert.equal(d.take(sat),null);
    assert.equal(d.take(native),null);
  }
});
test('two approvals cannot be consumed in reverse, against another pool, or by a different action',()=>{
  for (const [cmd,coin] of [[native,'ETH'],[sat,'BTC'],['wallet_earn_withdraw','ETH']]) {
    const d=driver();
    d.first(); d.second();
    assert.equal(d.take(cmd,coin),null);
    assert.equal(d.take(sat),null);
    assert.equal(d.take(note),null);
  }
});
test('expanding details preserves both reviews and each submission consumes only its own',()=>{
  for (const cmd of [native,note]) {
    const d=driver();
    d.first(); d.more(); d.second();
    assert.match(d.take(sat).text,/^First,/);
    assert.match(d.take(cmd).text,/^Then,/);
    assert.equal(d.take(cmd),null);
  }
});
