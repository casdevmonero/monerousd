import assert from 'node:assert/strict';
import test from 'node:test';
import { poolCreationMatches } from './settlement.mjs';

const tag = 'ab'.repeat(24), id = 'cd'.repeat(32);
const first = { status:'OK', kind:'token', symbol:'WC00001', supply_atomic:200000000000,
  asset_tag_hex:tag, asset_id:id, tx_hash:id };
const links = ['#/pools?token='+id, '#/token?t='+tag];
const matches = (receipt, hrefs) => poolCreationMatches(receipt, 'WC00001', '2000', hrefs);

test('create page puts the pool before the market and can reorder them', () => {
  assert.ok(matches(first, links));
  assert.ok(matches(first, links.slice().reverse()));
  for (const bad of [[], [links[0]], [links[1]], links.concat(links[0]),
    ['#/pools?token='+tag, links[1]], [links[0], '#/token?t='+'de'.repeat(24)]]) {
    assert.equal(matches(first, bad), false);
  }
});
test('direct second creation takes a whole supply once', () => {
  const second = {...first, symbol:'W3S123', supply_atomic:100000000000000};
  assert.ok(poolCreationMatches(second,'W3S123','1000000'));
  assert.equal(poolCreationMatches(second,'W3S123','100000000000000'), false);
});
test('reject missing, ambiguous or inconsistent creation results', () => {
  assert.equal(matches(null, links), false);
  for (const diff of [{status:'PARTIAL'}, {error:'denied'}, {kind:'nft'}, {symbol:'WC00002'},
    {supply_atomic:first.supply_atomic+1}, {asset_id:tag}, {asset_tag_hex:id}, {tx_hash:'de'.repeat(32)},
    {asset_id:'0'.repeat(64),tx_hash:'0'.repeat(64)}, {asset_tag_hex:'0'.repeat(48)}]) {
    assert.equal(matches({...first,...diff}), false);
  }
});
