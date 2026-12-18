// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
// GOVERNANCE: the validator set, LIVE, as a chart (user 2026-11-10: one validator section, "with live validator
// stats chart"). One bar per validator, as tall as the SAT bonded behind it; this wallet's own node is the orange one.
// The figures are the chain's public ones, read through this wallet's own node while the page is open:
//
//   wallet_delegations   every validator and the SAT bonded behind it (the list the Delegate card already uses)
//   /validator_id        which of them this wallet's node is
//   wallet_my_bond       this node's uptime and whether it is on duty
//
// Nothing is drawn that was not read: with no answer the chart says so, and with no validators it says that. A bar
// that is tapped is chosen for delegating (it fills the Delegate card's validator box); nothing is sent by a tap.
//
// TWO-PARTY-REVIEWED: page presentation code, not a test; it builds no endpoint and moves no money.
'use strict';

(function () {
  const el = (id) => document.getElementById(id);
  const SHOWN = 40; // bars that fit a phone's width; the smallest validators past it are drawn together as one
  const fmt = (n, digits) => Number(n).toLocaleString(undefined, { maximumFractionDigits: digits == null ? 2 : digits });
  let busy = false;
  let seats = null, identity = null;

  async function read() {
    const d = { validators: null, mine: '', bond: null, why: '' };
    try { const v = await nodeRpc('/validator_id'); d.mine = String((v && v.validator_id_hex) || '').toLowerCase(); } catch (_) { /* shown without the highlight */ }
    try { d.bond = await walletCore('wallet_my_bond'); } catch (_) { /* this node's own line is left out */ }
    return d;
  }

  // The chart and card share the same wallet read and account lifetime.
  function render() {
    draw({...identity, validators:seats, why:'Validator weights unavailable.'});
  }
  window.renderValidatorWeights = rows => {
    seats = rows && rows.map(v=>({id:v.validator.toLowerCase(), sat:BigInt(v.sat_atomic)}));
    if (!rows) { identity = null; delete el('vxShare').dataset.chosen; }
    render();
  };

  function say(big, sub, share) {
    if (el('vxCount')) el('vxCount').textContent = big;
    if (el('vxSub')) el('vxSub').textContent = sub;
    if (el('vxShare')) el('vxShare').textContent = share || '';
  }

  // How few of the largest validators together hold more than a third of the bonded SAT: the smaller this is, the
  // more the set leans on a few.
  function thirdHeldBy(sorted, total) {
    let sum = 0n;
    for (let i = 0; i < sorted.length; i++) { sum += sorted[i].sat; if (sum * 3n > total) return i + 1; }
    return sorted.length;
  }

  function draw(d) {
    const plot = el('vxPlot');
    if (!plot) return;
    const live = el('vxLive');
    if (d.validators === null) {
      plot.textContent = '';
      plot.setAttribute('data-empty', d.why);
      if (live) live.hidden = true;
      say('—', d.why, '');
      return;
    }
    if (live) live.hidden = false;
    const all = d.validators.slice().sort((a, b) => a.sat === b.sat ? 0 : a.sat < b.sat ? 1 : -1);
    const total = all.reduce((s, v) => s + v.sat, 0n);
    if (!all.length || !(total > 0)) {
      plot.textContent = '';
      plot.setAttribute('data-empty', 'No validator has bonded yet. The first bond appears here.');
      say('0 validators', 'Nobody has bonded SAT yet.', '');
      return;
    }
    plot.removeAttribute('data-empty');
    // the bars: the largest validators one each; past what fits, the rest together
    let bars = all.slice(0, SHOWN).map((v) => ({ key: v.id, sat: v.sat, label: v.id.slice(0, 10) + '…', id: v.id }));
    if (all.length > SHOWN) {
      const rest = all.slice(SHOWN - 1);
      bars = bars.slice(0, SHOWN - 1).concat([{ key: 'rest', sat: rest.reduce((s, v) => s + v.sat, 0n), label: rest.length + ' smaller validators', id: '' }]);
    }
    const top = bars.reduce((n,b) => b.sat > n ? b.sat : n, 0n);
    const have = new Map([...plot.children].map((c) => [c.dataset.key, c]));
    const want = new Set(bars.map((b) => b.key));
    for (const [key, node] of have) if (!want.has(key)) node.remove();
    bars.forEach((b, i) => {
      let bar = have.get(b.key);
      if (!bar) {
        bar = document.createElement('button');
        bar.type = 'button';
        bar.className = 'vx-bar';
        bar.dataset.key = b.key;
        bar.style.height = '0%';
        bar.addEventListener('click', () => choose(bar));
      }
      // kept in order of size, so a validator that grows moves along the row
      if (plot.children[i] !== bar) plot.insertBefore(bar, plot.children[i] || null);
      const share = Number(b.sat) * 100 / Number(total);
      bar.dataset.id = b.id;
      bar.dataset.say = b.label + ' · ' + potDecimal(b.sat) + ' SAT · ' + fmt(share, 1) + '% of the bonded SAT';
      bar.title = bar.dataset.say;
      bar.setAttribute('aria-label', bar.dataset.say);
      bar.classList.toggle('me', !!d.mine && b.id === d.mine);
      const height = Math.max(3, Number(b.sat) * 100 / Number(top));
      // set after the bar is in the page, so a new bar grows from the floor
      requestAnimationFrame(() => { bar.style.height = height.toFixed(2) + '%'; });
    });
    const k = thirdHeldBy(all, total);
    say(all.length + (all.length === 1 ? ' validator' : ' validators'),
      potDecimal(total) + ' SAT bonded · the ' + (k === 1 ? 'largest holds' : k + ' largest hold') + ' a third of it');
    const mine = d.mine ? all.find((v) => v.id === d.mine) : null;
    const up = d.bond && d.bond.uptime_pct != null ? ' · uptime ' + d.bond.uptime_pct + '%' : '';
    const duty = d.bond && d.bond.retired ? ' · retired' : (d.bond && d.bond.drawn === true ? ' · on duty' : (d.bond && d.bond.drawn === false ? ' · resting' : ''));
    const selected = plot.querySelector('.sel');
    if (selected && el('vxShare')?.dataset.chosen) {
      el('vxShare').textContent = selected.dataset.say + (selected.dataset.id ? ' · chosen for Delegate SAT below' : '');
    } else if (el('vxShare')) {
      delete el('vxShare').dataset.chosen;
      el('vxShare').textContent = mine ? ('This node: ' + potDecimal(mine.sat) + ' SAT · ' + fmt(Number(mine.sat) * 100 / Number(total), 1) + '%' + up + duty) : d.mine ? 'This node is not a validator' : 'Node identity unavailable';
    }
  }

  // A tapped bar is the validator to delegate to: the Delegate card's box is filled, nothing is sent.
  function choose(bar) {
    const plot = el('vxPlot');
    for (const b of plot.children) b.classList.toggle('sel', b === bar && !bar.classList.contains('sel'));
    const on = bar.classList.contains('sel');
    const share = el('vxShare');
    if (share) {
      if (on) { share.dataset.chosen = '1'; share.textContent = bar.dataset.say + (bar.dataset.id ? ' · chosen for Delegate SAT below' : ''); }
      else { delete share.dataset.chosen; refresh(); }
    }
    const box = el('delegateValidator');
    if (box && bar.dataset.id) box.value = on ? bar.dataset.id : '';
  }

  async function refresh() {
    if (busy || !el('vxPlot')) return;
    busy = true;
    const session = state.holdings, network = state.net, revision = _paymentRevision;
    try {
      const next = await read();
      if (session === state.holdings && network === state.net && revision === _paymentRevision && showing()) {
        identity = next;
        render();
      }
    } finally { busy = false; }
  }

  const showing = () => { const v = document.querySelector('.view[data-view="governance"]'); return !!v && v.classList.contains('active') && document.visibilityState === 'visible'; };

  document.addEventListener('DOMContentLoaded', () => {
    const view = document.querySelector('.view[data-view="governance"]');
    if (!view) return;
    // read when the page is opened, and every ten seconds while it is on screen
    new MutationObserver(() => { if (showing()) refresh(); }).observe(view, { attributes: true, attributeFilter: ['class'] });
    setInterval(() => { if (showing()) refresh(); }, 10000);
    document.addEventListener('visibilitychange', () => { if (showing()) refresh(); });
    if (showing()) refresh();
  });
})();
