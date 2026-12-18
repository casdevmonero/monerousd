// Directory acknowledgements only, never evidence of a peer's ledger.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,rmdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import * as peer from './peer_observation.mjs';

test('a pool snapshot waits for its own peer confirmation before the next action',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'pool-observation-'));
  const created=[];
  t.after(()=>{ for(const path of created) rmdirSync(path); rmdirSync(dir); });
  const confirm=stage=>{const path=join(dir,stage);mkdirSync(path);created.push(path);};
  const actions=[];
  for (const stage of ['first_pool','buy','sell','claim','lock','unlock','remove_locked','remove','second_pool','swap','book_ask']) {
    const seen=await peer.poolObservation(dir,stage,()=>{
      actions.push('sent');
      setImmediate(()=>{confirm(stage);actions.push('verified');});
    },Date.now()+600);
    assert.equal(seen,true);
    assert.equal(actions.at(-1),'verified');
    assert.equal(await peer.poolObservation(dir,stage,()=>assert.fail('duplicate'),Date.now()+600),false);
  }
  assert.equal(actions.length,22);
});
test('a different stage, expired window, or absent peer cannot release an order',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'pool-sequence-'));
  const wrong=join(dir,'first_pool');
  mkdirSync(wrong);
  t.after(()=>{rmdirSync(wrong);rmdirSync(dir);});
  const never=()=>assert.fail('cannot emit without a peer or time');
  assert.equal(await peer.poolObservation(null,'sell',never,Date.now()+600),false);
  assert.equal(await peer.poolObservation(dir,'sell',never,Date.now()-1),false);
  assert.equal(await peer.poolObservation(dir,'second_pool',()=>{},Date.now()+30),false);
});
