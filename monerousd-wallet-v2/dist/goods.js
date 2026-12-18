// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
// Goods and services, for someone who is not technical:
//
//   SELLING  (Merchant page)  type what it is and the price, press Create sale, send the link. Nothing else.
//   BUYING   (Pay page)       paste or open the link, read one sentence, press Pay.
//   WAITING  (Wallet page)    money being held for a purchase shows there with one button: "I have it".
//
// The two wallets talk to each other by themselves (`sale_sync` in the wallet core); nobody copies a code unless a
// wallet was closed in between. Every button calls one wallet-core command and this file holds no money logic. The
// core asks for Touch ID with the one sentence that says what will happen, before anything is spent.
//
// TWO-PARTY-REVIEWED: page code, not a test; it builds no endpoint. A purchase's two wallets are checked on real
// nodes by scratchpad/net/goods.py.
'use strict';

const goods = { offer: null, how: 'held', link: '', until: 0, pending:new Set() };
let buyerRead = 0, sellerRead = 0;
let pendingClaims = new Set();
let downloadChecks = new Map();

function gEl(id) { return document.getElementById(id); }
function gSay(id, text, bad) { const e = gEl(id); if (e) { e.textContent = text || ''; e.classList.toggle('err', !!bad); } }
function gWhy(e) { return String((e && (e.message || e)) || 'Something went wrong.'); }
function goodsUnits(value) {
  if (typeof value === 'number' && !Number.isSafeInteger(value)) return null;
  if (!['number','string','bigint'].includes(typeof value) || !/^(0|[1-9]\d{0,19})$/.test(String(value))) return null;
  const n = BigInt(value);
  return n <= 0xffffffffffffffffn ? n : null;
}
function depositUnits(exact, legacy) {
  if (exact === undefined) return goodsUnits(legacy);
  const n = typeof exact === 'string' ? goodsUnits(exact) : null;
  if (n === null || legacy === undefined) return n;
  // The numeric compatibility field may round during JSON decoding.
  // Check its expected representation, keeping the decimal as the value.
  const agrees = typeof legacy === 'number' ? Number(n) === legacy : goodsUnits(legacy) === n;
  return agrees ? n : null;
}
function gUsd(atomic) {
  const units = goodsUnits(atomic);
  return units === null ? 'Amount unverified' : usdAtomicText(units);
}
function gWhen(ms) { return new Date(Number(ms)).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }); }
function gNode(tag, cls, text) { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; }
async function gCopy(text) { try { await navigator.clipboard.writeText(text); return true; } catch (_) { return false; } }
function gSize(bytes) { const n = Number(bytes) || 0; return n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : (n >= 1024 ? Math.ceil(n / 1024) + ' KB' : n + ' bytes'); }
// A file the owner picked, as the base64 the wallet core takes.
function gFileBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).slice(String(r.result).indexOf(',') + 1));
    r.onerror = () => reject(new Error('The file could not be read.'));
    r.readAsDataURL(file);
  });
}
const isLink = (t) => /^monerousd:(pay|sale)\?/.exec(String(t || '').trim()) !== null;
const isSale = (t) => String(t || '').trim().startsWith('monerousd:sale?');

// ── BUYING: a shop's or a seller's link, paid from the Pay box ──────────────────────────────────────────────
// The "Pay to" box takes a @name, an address or a link. With a link in it the amount is the link's own, so the
// amount box steps aside and the link is read before anything is paid.
function clearGoodsOffer() {
  clearTimeout(goods.reading);
  goods.offer = null;
  gEl('goodsOfferBox').style.display = 'none';
  gEl('goodsOfferSentence').textContent = '';
  gEl('btnGoodsPay').disabled = true;
  const relay = gEl('goodsRelay');
  if (relay) { relay.value = ''; relay.hidden = true; }
  gSay('goodsLinkStatus', '');
}
function resetGoodsSession() {
  clearGoodsOffer();
  buyerRead++;
  sellerRead++;
  pendingClaims = new Set();
  downloadChecks = new Map();
  gSay('goodsDownloadNews','');
  goods.until = 0;
  for (const id of ['goodsPurchases','goodsSales','goodsRefundNews','goodsReleaseNews','goodsConfirmationNews','goodsSubscriptionNews','goodsBuyerNews','goodsSellerNews']) gEl(id)?.replaceChildren();
  gEl('heldCard').hidden = true;
  goods.pending = new Set();
  goods.link = '';
  gEl('mxLink').value = '';
  gEl('mxLinkTitle').textContent = '';
  gEl('mxLinkBox').style.display = 'none';
  gEl('payPanel').classList.remove('paying-link');
  for (const id of ['mxTitle','mxPrice','mxBond','mxDeposit','mxFile']) if (gEl(id)) gEl(id).value = '';
  gSay('mxStatus', '');
  gEl('btnMxCreate').disabled = false;
  document.querySelector('.mx-newsale')?.classList.remove('created');
}
function goodsToChanged() {
  clearGoodsOffer();
  const link = gEl('sendTo').value.trim();
  gEl('payPanel').classList.toggle('paying-link', isLink(link));
  if (isLink(link)) goods.reading = setTimeout(() => goodsReviewLink(link), 300);
}

function goodsCurrent(order) {
  return order && goods.offer === order && !order.signal.aborted && !state.openingWallet &&
    order.link === gEl('sendTo').value.trim();
}
// A shop opens one vault and a later return spends it once. A direct
// payment may instead need several inputs. Do not reuse that fee here.
function shopEscrow(offer) {
  const amount = goodsUnits(offer.amount_atomic), fee = goodsUnits(paymentUnits(String(NETWORK_FEE_USD)));
  if (!claimReplyOk(offer) || !amount || !fee || amount <= fee || offer.pieces !== 1 ||
      !Number.isSafeInteger(offer.deadline_ms) || offer.deadline_ms <= 0 ||
      offer.fee_atomic !== String(fee) || offer.refund_fee_atomic !== String(fee) ||
      offer.total_atomic !== String(amount + fee) || offer.refund_atomic !== String(amount - fee))
    throw Error('Cannot verify the escrow price, deadline or fees.');
  return {fee_atomic:String(fee),total_atomic:String(amount+fee),pieces:1,
    refund_fee_atomic:String(fee),refund_atomic:String(amount-fee),deadline_ms:offer.deadline_ms};
}

// A direct sale can hold the price in several vaults. The seller's
// delivery bond never contributes to the buyer's funding or return.
function directFunding(offer) {
  const q = offer.funding;
  const deposit = offer.mode === 'protected' ? offer.deposit_atomic : 0;
  if (!claimReplyOk(offer) || !claimReplyOk(q) || q.mode !== offer.mode || q.amount_atomic !== offer.amount_atomic ||
      !Number.isSafeInteger(deposit) || deposit < 0 || deposit >= offer.amount_atomic || q.deposit_atomic !== deposit ||
      !Number.isSafeInteger(q.parts) || q.parts < 1 || q.parts > 16 || (q.mode === 'subscription' && q.parts !== 1))
    throw Error('Cannot verify this sale or the number of payments.');
  const price = BigInt(offer.amount_atomic), escrow = price - BigInt(deposit);
  const fees = BigInt(paymentUnits(String(NETWORK_FEE_USD))) * BigInt(q.parts);
  if (fees <= 0n || escrow <= fees || q.funding_fee_atomic !== String(fees) ||
      q.funding_total_atomic !== String(escrow + fees) || q.refund_atomic !== String(escrow - fees))
    throw Error('Cannot verify the sale fees and return.');
  return {mode:q.mode,amount_atomic:q.amount_atomic,parts:q.parts,deposit_atomic:deposit,
    funding_fee_atomic:q.funding_fee_atomic,funding_total_atomic:q.funding_total_atomic,refund_atomic:q.refund_atomic};
}

// The deposit transfer selects its own inputs later. It needs at least
// one fee, but the number of inputs is not known at review time.
function minimumSaleDebit(q) {
  return BigInt(q.funding_total_atomic) + BigInt(q.deposit_atomic) +
    (q.deposit_atomic ? BigInt(paymentUnits(String(NETWORK_FEE_USD))) : 0n);
}

function saleCosts(q) {
  const label = q.deposit_atomic ? 'Escrow subtotal' : q.mode === 'subscription' ? 'Total per period' : 'Total';
  return label + ' ' + gUsd(q.funding_total_atomic) + ' including ' + gUsd(q.funding_fee_atomic) + ' in funding fees.' +
    (q.deposit_atomic ? ' The ' + gUsd(q.deposit_atomic) + ' deposit and its network fee are separate. ' +
      'You need at least ' + gUsd(minimumSaleDebit(q)) + ' in all. The deposit fee depends on the inputs used.' : '');
}

function escrowSubmitted(done, review) {
  return claimReplyOk(done) && done.submitted === true && done.paid === undefined && done.mode === 'protected' &&
    typeof done.shop_told === 'boolean' && typeof done.id === 'string' && /^[a-f0-9]{32}$/.test(done.id) &&
    claimReplyOk(done.funded) && done.funded.kind === 'funded' && done.funded.id === done.id &&
    Object.entries(review).every(([k,v]) => done[k] === v);
}
async function goodsReviewLink(link) {
  const text = String(link || gEl('sendTo').value || '').trim();
  if (state.openingWallet) return;
  clearGoodsOffer();
  if (goods.pending.has(text)) {
    gSay('goodsLinkStatus', 'This order is being submitted. Check Wallet before paying again.');
    return;
  }
  if (!isLink(text)) { gSay('goodsLinkStatus', 'Check the payment link.', true); return; }
  gEl('sendTo').value = text;
  gEl('payPanel').classList.add('paying-link');
  const order = goods.offer = {link:text, signal:_activitySession.signal};
  const sale = isSale(text);
  gSay('goodsLinkStatus', sale ? 'Reading the sale…' : 'Asking the shop over the private network…');
  try {
    const offer = await walletCore(sale ? 'sale_read' : 'checkout_offer', {link:text});
    if (!goodsCurrent(order)) return;
    const amount = offer?.amount_atomic;
    const modes = sale ? ['protected','download','subscription'] : ['protected','pay_now'];
    if (!Number.isSafeInteger(amount) || amount <= 0 || offer.amount_usdm !== amount/1e8 ||
        !modes.includes(offer.mode) || !['open','accepted'].includes(offer.status) ||
        typeof offer.sentence !== 'string' || !offer.sentence.trim()) throw Error('Cannot verify this order or its price.');
    let sentence = offer.sentence;
    const balance = await walletCore('wallet_balance');
    if (!goodsCurrent(order)) return;
    if (!verifiedHomeRead(balance)) throw Error('Cannot verify the balance.');
    if (offer.mode === 'pay_now') {
      if (!/^[0-9a-f]{32}$/.test(offer.charge_id)) throw Error('Cannot verify the shop charge.');
      const q = await quotedAssetFee(balance, 'USDM', amount);
      if (!goodsCurrent(order)) return;
      const total = amount + q.max_fee_atomic;
      if (!Number.isSafeInteger(total) || total > balance.atomic) throw Error('Insufficient spendable funds including the fee.');
      order.quote = q;
      sentence += ' Network fee ' + gUsd(q.max_fee_atomic) + '. Total ' + gUsd(total) + '.';
    } else if (sale) {
      const q = directFunding(offer);
      if (BigInt(balance.atomic) < minimumSaleDebit(q))
        throw Error('Insufficient spendable funds for this sale and its funding fees.');
      order.funding = q;
      sentence += ' ' + saleCosts(q) + ' Returning all held payments would credit ' + gUsd(q.refund_atomic) +
        ' after another ' + gUsd(q.funding_fee_atomic) + ' in fees. Combined escrow fees ' +
        gUsd(2n * BigInt(q.funding_fee_atomic)) + '.';
    } else {
      const escrow = shopEscrow(offer);
      if (goodsUnits(balance.atomic) < BigInt(escrow.total_atomic))
        throw Error('Cannot verify spendable funds for this escrow and fee.');
      order.escrow = escrow;
      sentence += ' Funding fee ' + gUsd(escrow.fee_atomic) + '. Total ' + gUsd(escrow.total_atomic) +
        '. A refund would return ' + gUsd(escrow.refund_atomic) + ' after another ' + gUsd(escrow.refund_fee_atomic) +
        ' fee. Combined fees ' + gUsd(BigInt(escrow.fee_atomic) + BigInt(escrow.refund_fee_atomic)) + '.';
    }
    order.offer = offer;
    gEl('goodsOfferSentence').textContent = sentence;
    gEl('goodsOfferBox').style.display = '';
    gEl('goodsRelay').hidden = !(sale && offer.mode === 'protected');
    gEl('btnGoodsPay').disabled = false;
    gSay('goodsLinkStatus', '');
  } catch (e) {
    if (goodsCurrent(order)) { clearGoodsOffer(); gSay('goodsLinkStatus', gWhy(e), true); }
  }
}

async function goodsPayLink() {
  const order = goods.offer;
  if (!goodsCurrent(order) || !order.offer || goods.pending.has(order.link) || gEl('btnGoodsPay').disabled) return;
  const {link,offer,quote,escrow,funding} = order;
  const pending = goods.pending;
  pending.add(link);
  gEl('btnGoodsPay').disabled = true;
  gSay('goodsLinkStatus', 'Paying…');
  const sale = isSale(link);
  const review = {mode:offer.mode, amount_atomic:offer.amount_atomic, title:offer.title, merchant:offer.merchant,
    deadline_ms:offer.deadline_ms, charge_id:offer.charge_id, fee_atomic:quote?.max_fee_atomic, pieces:quote?.pieces,...escrow};
  let message;
  try {
    const relay = sale && offer.mode === 'protected' ? gEl('goodsRelay').value.trim() : '';
    const done = await walletCore(sale ? 'sale_buy' : 'checkout_pay', sale ? {link,relay:relay||null,review:funding} : {link,review});
    if (!goodsCurrent(order)) return;
    if (done?.amount_atomic === offer.amount_atomic) {
      if (sale && funding && claimReplyOk(done) && done.waiting_for_seller === true && done.paid === undefined &&
          typeof done.id === 'string' && /^[a-f0-9]{32}$/.test(done.id) &&
          Object.entries(funding).every(([k,v]) => done[k] === v)) {
        message = 'Order sent. Funding pending. ' + saleCosts(funding) +
          (offer.mode === 'download' ? ' Check Downloads for delivery.' : ' Waiting for the seller. Track the order in Wallet.');
      }
      if (!sale && claimReplyOk(done) && done.mode === offer.mode) {
        if (quote && done.paid === true && done.charge_id === offer.charge_id && done.fee_atomic === quote.max_fee_atomic &&
            done.pieces === quote.pieces && done.total_atomic === offer.amount_atomic + quote.max_fee_atomic)
          message = 'Payment submitted. Total ' + gUsd(done.total_atomic) + ' including ' + gUsd(done.fee_atomic) + ' fee. Recipient confirmation pending.';
        if (escrow && escrowSubmitted(done,escrow))
          message = 'Escrow funding submitted. Total ' + gUsd(escrow.total_atomic) + ' including ' + gUsd(escrow.fee_atomic) +
            ' fee. Confirmation pending.' + (done.shop_told ? '' : ' Shop notice unconfirmed. Check Wallet before paying again.');
      }
    }
  } catch (_) { /* A missing response cannot tell us whether any funds moved. */ }
  finally { pending.delete(link); }
  if (!goodsCurrent(order)) return;
  gEl('sendTo').value = '';
  goodsToChanged();
  gSay('goodsLinkStatus', message || 'Payment status uncertain. Do not pay again. Check Wallet and confirm with the seller.', !message);
  goodsWatch();
}

// A payment link opened anywhere on this device lands on the Pay page, already read and waiting for one tap.
function goodsOpenLink(link) {
  if (typeof switchView === 'function') switchView('send');
  if (typeof setSendMode === 'function') setSendMode('pay');
  if (window.mobileLayout) window.mobileLayout.open('send', 'Pay');
  goodsReviewLink(link);
}

// ── one purchase or sale, as a row ──────────────────────────────────────────────────────────────────────────
// `field` (optional) is a quiet code box for the rare case the wallets could not talk: { summary, placeholder, label, run }.
function gRow(p, buttons, field) {
  const {signal} = _activitySession;
  const row = gNode('div', 'goods-row' + (p.locked ? (p.deadline_passed ? ' late' : ' held') : ''));
  const head = gNode('div', 'goods-row-head');
  head.append(gNode('b', null, p.title || 'Purchase'), gNode('span', 'goods-row-amt', p.amountText != null ? p.amountText : gUsd(p.amount)));
  const meta = gNode('div', 'goods-row-meta');
  meta.append(gNode('span', 'mx-pill ' + (p.pill || ''), p.status), gNode('span', null, p.when || ''));
  const say = gNode('div', 'goods-row-say');
  const guard = (b, run) => async () => {
    if (signal.aborted || !row.isConnected || state.openingWallet || b.disabled) return;
    const controls = [...row.querySelectorAll('button:not(:disabled)')];
    for (const control of controls) control.disabled = true;
    try {
      const out = await run();
      if (!signal.aborted && typeof out === 'string') say.textContent = out;
      if (!signal.aborted && out?.refreshOrder) {
        for (const input of row.querySelectorAll('input')) input.value = '';
        row.remove();
        if (out.refreshOrder === 'seller') renderSales();
        else renderPurchases();
      }
    } catch (e) { if (!signal.aborted) say.textContent = gWhy(e); }
    finally { for (const control of controls) control.disabled = false; }
  };
  row.append(head, meta);
  if (buttons.length) {
    const acts = gNode('div', 'goods-row-acts');
    for (const [label, run, primary] of buttons) {
      const b = gNode('button', 'btn ' + (primary ? 'btn-primary' : 'btn-ghost'), label);
      b.addEventListener('click', guard(b, run));
      acts.appendChild(b);
    }
    row.appendChild(acts);
  }
  // one quiet box per field; a field with `file` takes a file the owner picks instead of typed text
  for (const one of (Array.isArray(field) ? field : (field ? [field] : []))) {
    const more = gNode('details', 'goods-row-more');
    more.appendChild(gNode('summary', null, one.summary));
    const line = gNode('div', 'goods-row-code');
    const input = gNode('input');
    if (one.file) { input.setAttribute('type', 'file'); input.setAttribute('accept', one.file); }
    else { input.setAttribute('placeholder', one.placeholder); input.setAttribute('autocomplete', 'off'); input.setAttribute('spellcheck', 'false'); }
    const go = gNode('button', 'btn btn-ghost', one.label);
    if (one.preview) input.addEventListener('input', () => {
      more.querySelector('summary').textContent = one.preview(input.value.trim()) || one.summary;
    });
    go.addEventListener('click', guard(go, () => one.run(one.file ? input.files[0] : input.value.trim())));
    line.append(input, go);
    more.appendChild(line);
    row.appendChild(more);
  }
  row.appendChild(say);
  return row;
}

// One row per purchase. A purchase held from several of the buyer's notes is several parts underneath; the buyer sees
// one row with the whole price, and every action acts on all of its parts.
async function gList(role) {
  const {signal} = _activitySession;
  const all = await walletCore('purchase_list');
  if (signal.aborted) return [];
  const rows = (all.purchases || []).filter(p => p.role === role)
    .map(p => ({...p, amount:p.amount_atomic ?? p.amount}));
  let groups = {};
  if (role === 'buyer') {
    let known = false;
    try {
      const map = await walletCore('sale_groups');
      if (map && typeof map === 'object' && !Array.isArray(map)) {
        groups = map;
        known = true;
      }
    } catch (_) { /* An unreadable route is not a request to reveal a code. */ }
    if (signal.aborted) return [];
    for (const p of rows) {
      if (!known || typeof p.shop_linked !== 'boolean') continue;
      if (Object.hasOwn(groups,p.id)) {
        if (!p.shop_linked && /^[a-f0-9]{32}$/.test(groups[p.id])) p.route = 'sale';
      } else p.route = p.shop_linked ? 'shop' : 'manual';
    }
  }
  const byKey = new Map();
  for (const p of rows.filter((r) => r.kind !== 'bond')) {
    const key = groups[p.id] || p.id;
    const g = byKey.get(key);
    if (!g) { byKey.set(key, {...p, ids:[p.id], parts:[p], bonds:[]}); continue; }
    const previous = goodsUnits(g.amount), part = goodsUnits(p.amount);
    g.amount = previous === null || part === null ? null : goodsUnits(previous + part);
    g.locked = g.locked && p.locked;
    if (p.route !== g.route) g.route = null;
    g.deadline_passed = g.deadline_passed && p.deadline_passed;
    g.ids.push(p.id);
    g.parts.push(p);
  }
  // a bond is never part of the price: it rides its purchase's row, or stands alone when this wallet posted it
  for (const p of rows.filter((r) => r.kind === 'bond')) {
    const g = byKey.get(groups[p.id] || '');
    if (g && g.kind !== 'bond') g.bonds.push(p);
    else byKey.set(p.id, {...p, ids:[p.id], parts:[p], bonds:[]});
  }
  return [...byKey.values()];
}

// What a purchase's bonds add to its row: "seller bond $5.00 locked".
function gBondNote(p) {
  return (p.bonds || []).map((b) => ' · bond ' + gUsd(b.amount) + (b.locked ? ' locked' : ' pending')).join('');
}

// Every vault output pays its own fee. Only a matching submission can
// contribute to the pending credit. No claim button attests finality.
function claimPlan(parts, feeField) {
  const ids = new Set();
  let net = 0n, fees = 0n;
  for (const p of parts) {
    const gross = goodsUnits(p.amount);
    const fee = goodsUnits(p[feeField ?? (p.role === 'seller' ? 'claim_fee_atomic' : 'refund_fee_atomic')]);
    if (!p.id || ids.has(p.id) || !p.locked || !gross || !fee || gross <= fee) return null;
    ids.add(p.id);
    net += gross - fee;
    fees += fee;
  }
  return ids.size && goodsUnits(net) && goodsUnits(fees) ? {net,fees} : null;
}
function claimMatches(p, r) {
  const amount = claimPlan([p]);
  return !!amount && claimReplyOk(r) && r.status === 'submitted' && r.id === p.id &&
    goodsUnits(r.amount_atomic) === goodsUnits(p.amount) && goodsUnits(r.fee_atomic) === amount.fees &&
    goodsUnits(r.credit_atomic) === amount.net;
}
function claimReplyOk(reply) {
  return walletReplyOk(reply) && (!Object.hasOwn(reply,'queued') || reply.queued === false);
}
function refundNotice(parts, uncertain) {
  const total = claimPlan(parts);
  const known = total ? 'Refund submitted. ' + gUsd(total.net) + ' pending after ' + gUsd(total.fees) + ' in fees. ' : '';
  const text = known + (uncertain ? 'Refund status uncertain. Do not repeat the request. Check Activity for each part.' : 'Final credit unverified.');
  gSay('goodsRefundNews', text, uncertain);
  gEl('heldCard').hidden = false;
}
function codedClaim(parts, text) {
  const codes = new Map();
  for (const code of text.split(/\s+/)) {
    const match = /^([a-f0-9]{32}):\S+$/i.exec(code);
    const id = match?.[1].toLowerCase();
    if (!id || codes.has(id)) return null;
    codes.set(id,code);
  }
  const selected = parts.filter(p => codes.has(p.id));
  if (selected.length !== codes.size || !claimPlan(selected)) return null;
  return {selected,codes};
}
async function requestRefund(parts, codes) {
  if (!claimPlan(parts)) return 'Cannot verify the refund amount and fees.';
  const {signal} = _activitySession, active = pendingClaims;
  if (parts.some(p => active.has(p.id))) return 'A refund is already in progress.';
  for (const p of parts) active.add(p.id);
  const known = [];
  try {
    for (const p of parts) {
      if (signal.aborted) return;
      const reply = codes ? await walletCore('purchase_refund',{code:codes.get(p.id)}) :
        await walletCore('purchase_reclaim',{id:p.id});
      if (signal.aborted || !claimReplyOk(reply) || !claimMatches(p, reply.refund)) break;
      known.push(p);
    }
  } catch (_) { /* The missing response cannot establish credit or failure. */ }
  finally { for (const p of parts) active.delete(p.id); }
  if (signal.aborted) return;
  refundNotice(known, known.length !== parts.length);
  goodsWatch();
  return {refreshOrder:true};
}

// A shop or seller may already have received a message when the reply is
// lost. Never try another delivery method after a cancellation or error.
async function confirmPurchase(p) {
  const {signal} = _activitySession, active = pendingClaims;
  if (active.has(p.id)) return;
  active.add(p.id);
  try {
    if (p.route === 'manual') {
      const code = await walletCore('purchase_code', {id:p.id});
      if (signal.aborted) return;
      if (typeof code !== 'string' || !codedClaim(p.parts,code)) return 'Cannot verify this release code.';
      return 'Release code for the seller: ' + code;
    }
    if (p.route !== 'sale' && p.route !== 'shop') return;
    const sale = p.route === 'sale';
    const out = await walletCore(sale ? 'sale_i_have_it' : 'checkout_hand_over', {id:p.id});
    if (signal.aborted) return;
    if (claimReplyOk(out) && out[sale ? 'sent' : 'handed_over'] === true) {
      gSay('goodsConfirmationNews', p.title + ' · Confirmation sent. Seller credit unverified.');
      goodsWatch();
      return;
    }
  } catch (_) {
    if (p.route === 'manual') return 'Release code not shown.';
  } finally { active.delete(p.id); }
  if (!signal.aborted) gSay('goodsConfirmationNews', p.title + ' · Confirmation status uncertain. Check with the seller before trying again.', true);
}

async function claimSale(p, text) {
  const claim = codedClaim(p.parts,text);
  if (!claim) return 'Enter the single release code for this sale.';
  const {signal} = _activitySession, active = pendingClaims;
  if (active.has(p.id)) return;
  active.add(p.id);
  let requested = false, matched = false;
  try {
    const code = claim.codes.get(p.id);
    const valid = await walletCore('purchase_check_code',{code});
    if (signal.aborted || state.openingWallet) return;
    if (valid !== true) return 'Invalid release code for this sale. Do not deliver.';
    requested = true;
    const reply = await walletCore('purchase_release',{code});
    matched = claimReplyOk(reply) && claimMatches(p,reply.release);
  } catch (_) {
    if (!requested) return 'Could not check the release code. Nothing submitted.';
  } finally { active.delete(p.id); }
  if (signal.aborted) return;
  const total = claimPlan(p.parts);
  gSay('goodsReleaseNews', (p.title || 'Sale') + (p.kind === 'bond' ? ' · Delivery bond' : '') + ' · ' + (matched
    ? 'Claim submitted. ' + gUsd(total.net) + ' pending after ' + gUsd(total.fees) + ' in fees. Final credit unverified.'
    : 'Claim status uncertain. Check Activity before trying again.'), !matched);
  return {refreshOrder:'seller'};
}

function saleClaimField(p, view) {
  const claim = claimPlan(p.parts);
  if (!claim) return null;
  view.when += ' · Claim ' + gUsd(claim.net) + ' after ' + gUsd(claim.fees) + ' in fees';
  return { summary: 'Enter a release code', placeholder: 'Release code', label: 'Claim payment',
    run: code => claimSale(p,code) };
}

// Local renewal can stop even when the return of one period's payment
// cannot be confirmed. Only the matching period can show a pending credit.
async function cancelSubscription(p) {
  const {signal} = _activitySession, active = pendingClaims;
  if (active.has(p.id)) return;
  active.add(p.id);
  let out;
  try { out = await walletCore('sale_cancel',{id:p.id}); }
  catch (_) { /* A missing response establishes neither renewal nor refund. */ }
  finally { active.delete(p.id); }
  if (signal.aborted) return;
  const known = claimReplyOk(out) && out.id === p.id && typeof out.renewal_stopped === 'boolean';
  const stopped = known && out.renewal_stopped;
  const sent = known && out.refund_status === 'submitted' && claimMatches(p,out.refund);
  const started = known && out.refund_status === 'period_started' && !out.refund;
  const schedule = stopped ? 'Renewal stopped for this order.' : 'Renewal status uncertain. Check the latest period.';
  let credit = 'Refund status uncertain. Check Activity before trying again.';
  if (sent) {
    const total = claimPlan([p]);
    credit = 'Refund submitted. ' + gUsd(total.net) + ' pending after a ' + gUsd(total.fees) + ' fee. Final credit unverified.';
  } else if (started) credit = 'This period has started. No refund requested for it.';
  gSay('goodsSubscriptionNews', (p.title || 'Subscription') + ' · ' + schedule + ' ' + credit,
    !stopped || !(sent || started));
  gEl('heldCard').hidden = false;
  return {refreshOrder:true};
}

// Save and dismissal are verified on the next ordinary download list.
// A missing reply is never a reason to repeat a file write.
function savedDownload(d) {
  return typeof d?.saved === 'string' && !!d.saved.trim();
}
async function updateDownload(d) {
  const {signal} = _activitySession, active = pendingClaims;
  if (active.has(d.id)) return;
  active.add(d.id);
  const dismiss = savedDownload(d);
  try { await walletCore(dismiss ? 'sale_download_saved' : 'sale_download', {id:d.id}); }
  catch (_) { /* Check the actual row even if the acknowledgement was lost. */ }
  finally { active.delete(d.id); }
  if (signal.aborted) return;
  downloadChecks.set(d.id,{dismiss,name:d.name,bytes:d.bytes});
  return {refreshOrder:true};
}
function checkDownloads(files) {
  for (const [id,check] of downloadChecks) {
    const rows = files?.filter(d => d?.id === id);
    if (!rows) continue;
    const ok = check.dismiss ? rows.length === 0 : rows.length === 1 && savedDownload(rows[0]) &&
      rows[0].name === check.name && rows[0].bytes === check.bytes;
    if (ok) downloadChecks.delete(id);
  }
  gSay('goodsDownloadNews', downloadChecks.size ? 'Download update unverified. Check your Downloads folder and Wallet.' : '',
    downloadChecks.size > 0);
}

// ── WAITING: money held for this wallet's purchases, on the Wallet page ─────────────────────────────────────
async function renderPurchases() {
  const read = ++buyerRead;
  const current = () => read === buyerRead;
  const card = gEl('heldCard');
  const box = gEl('goodsPurchases');
  if (!card || !box) return;
  let mine = [];
  let files = null;
  try { mine = await gList('buyer'); } catch (_) { mine = []; }
  if (!current()) return;
  try {
    const reply = await walletCore('sale_downloads');
    if (claimReplyOk(reply) && Array.isArray(reply.downloads) && reply.downloads.every(d =>
      typeof d?.id === 'string' && d.id && typeof d.name === 'string' && Number.isSafeInteger(d.bytes) && d.bytes >= 0))
      files = reply.downloads;
  } catch (_) { /* An unreadable list cannot verify dismissal. */ }
  if (!current()) return;
  let named = {};
  try { for (const o of ((await walletCore('sale_tracking_offers')).offers || [])) named[o.id] = o.tracking; } catch (_) { named = {}; }
  if (!current() || pendingClaims.size || goodsFieldInUse('goodsPurchases')) return;
  checkDownloads(files);
  files ??= [];
  mine = mine.filter(p => p.kind !== 'bond' || p.clock_refund === true);
  card.hidden = mine.length === 0 && files.length === 0 && !downloadChecks.size &&
    !['goodsRefundNews','goodsConfirmationNews','goodsSubscriptionNews'].some(id => gEl(id).textContent);
  box.textContent = '';
  // a download that arrived: it is written to the Downloads folder by itself, and this row says where
  for (const d of files) {
    const check = downloadChecks.get(d.id);
    if (check && (d.name !== check.name || d.bytes !== check.bytes || files.filter(file => file.id === d.id).length !== 1)) {
      box.appendChild(gRow({title:check.name,amountText:gSize(check.bytes),status:'Download state unverified',pill:'warn'},[],null));
      continue;
    }
    const saved = savedDownload(d);
    const where = saved ? d.saved.split(/[\\/]/).slice(-2).join(' / ') : d.name;
    const view = { title: d.title || d.name, amountText: gSize(d.bytes), locked: true, deadline_passed: false,
      status: saved ? 'Download saved' : 'Download ready', pill: 'good', when: where };
    box.appendChild(gRow(view, [[saved ? 'Done' : 'Save file', () => updateDownload(d), !saved]], null));
  }
  for (const p of mine) {
    const view = Object.assign({}, p, p.locked
      ? { status: p.deadline_passed ? 'Refund available' : 'In escrow', pill: p.deadline_passed ? 'warn' : 'good', when: (p.deadline_passed ? 'since ' : 'refundable after ') + gWhen(p.deadline_ms) + gBondNote(p) }
      : { status: 'Awaiting seller', pill: '', when: '' });
    const buttons = [];
    let field = null;
    const claimable = [...p.parts,...p.bonds].filter(r => r.locked && r.clock_refund === true && r.deadline_passed);
    const refund = claimPlan(claimable);
    if (refund) {
      view.when += ' · Refund ' + gUsd(refund.net) + ' after ' + gUsd(refund.fees) + ' in network fees';
      buttons.push(['Claim refund', () => requestRefund(claimable), true]);
    }
    if (p.kind === 'bond') {
      view.title = (p.title || 'Purchase') + ' · Delivery bond';
      if (p.locked && p.route === 'manual') buttons.push(['Show release code', () => confirmPurchase(p)]);
      box.appendChild(gRow(view, buttons, null));
      continue;
    }
    if (p.kind === 'sub') {
      view.status = p.locked ? 'Payment in escrow' : 'Subscription payment unverified';
      view.pill = '';
      view.when = p.deadline_passed ? 'Period started · merchant credit unverified' : 'Period starts ' + gWhen(p.deadline_ms);
      const plan = claimPlan([p]);
      if (!p.deadline_passed && plan)
        view.when += ' · Cancel before then for ' + gUsd(plan.net) + ' after a ' + gUsd(plan.fees) + ' fee';
      // Only hide an expired period when the wallet positively reports
      // that it has no active schedule for this row.
      if (p.route !== 'manual' || !p.deadline_passed)
        buttons.push(['Cancel subscription', () => cancelSubscription(p)]);
      box.appendChild(gRow(view, buttons, null));
      continue;
    }
    if (p.kind === 'key') {
      // a download: the seller's wallet takes the payment by releasing the file's key; there is nothing to confirm
      view.status = p.locked ? (p.deadline_passed ? 'Refund available' : 'In escrow') : 'Awaiting seller';
      view.pill = p.locked ? (p.deadline_passed ? 'warn' : 'good') : '';
      if (p.locked) {
        const plan = claimPlan(p.parts,'funding_fee_atomic');
        const gross = goodsUnits(p.amount);
        const total = plan && gross && goodsUnits(gross + plan.fees);
        const cost = total ? 'Funding total ' + gUsd(total) + ' including ' + gUsd(plan.fees) + ' in fees' : 'Funding cost unverified';
        view.when = (p.deadline_passed ? 'File release overdue' : 'Waiting for your file') + ' · ' + cost + ' · ' + view.when;
      }
      box.appendChild(gRow(view, buttons, null));
      continue;
    }
    // THE BUYER accepts a tracking number; a seller's word alone never pins a parcel. The wallet core asks first, in
    // plain words: accept only if the carrier's own page shows the parcel going to your address.
    const offered = (p.ids || [p.id]).map((id) => named[id]).find(Boolean);
    if (p.locked && offered) {
      view.when = 'the seller shipped parcel ' + offered + ' · ' + view.when;
      buttons.push(['Accept tracking', async () => {
        const id = (p.ids || [p.id]).find((x) => named[x]);
        const out = await walletCore('sale_accept_tracking', { id });
        goodsWatch();
        return 'Parcel ' + out.tracking + ' accepted. When the carrier reports it delivered, your payment is released automatically.';
      }]);
    }
    if (p.locked) {
      if (p.route) buttons.push([p.route === 'manual' ? 'Show release code' : 'Confirm receipt', () => confirmPurchase(p), true]);
      else view.when += ' · Confirmation route unavailable';
      const coded = claimPlan(p.parts);
      if (coded) field = {
        summary: 'Enter a refund code', placeholder: 'Refund code', label: 'Claim refund',
        preview: text => {
          const claim = codedClaim(p.parts,text);
          if (!claim) return text ? 'Check the codes for this purchase' : '';
          const total = claimPlan(claim.selected);
          return 'Refund ' + gUsd(total.net) + ' after ' + gUsd(total.fees) + ' in fees';
        },
        run: text => {
          const claim = codedClaim(p.parts,text);
          return claim ? requestRefund(claim.selected,claim.codes) : 'Enter the refund codes for this purchase only, once each.';
        }
      };
      // a shop that called the sale off answers with its refund code, and the money comes back by itself
      const {signal} = _activitySession;
      walletCore('checkout_status', { id: p.id }).then(s => {
        if (signal.aborted || !s?.refunded) return;
        const ok = claimReplyOk(s) && claimMatches(p.parts[0], s.refund);
        refundNotice(ok ? [p.parts[0]] : [], !ok);
        renderPurchases();
      }).catch(() => {});
    }
    box.appendChild(gRow(view, buttons, field));
  }
}

// ── SELLING: the Merchant page ─────────────────────────────────────────────────────────────────────────────
function mxHow(how) {
  goods.how = how;
  for (const b of document.querySelectorAll('.mx-opt')) {
    const on = b.dataset.how === how;
    b.classList.toggle('active', on);
    b.setAttribute('aria-checked', on ? 'true' : 'false');
  }
  const days = gEl('mxDaysRow');
  if (days) days.hidden = how !== 'held';
  const more = gEl('mxMore');
  if (more) more.hidden = how !== 'held';
  const every = gEl('mxEveryRow');
  if (every) every.hidden = how !== 'every';
  const file = gEl('mxFileRow');
  if (file) file.hidden = how !== 'file';
  // a phone shows the option names only, and the chosen one's sentence under them
  const note = gEl('mxHowNote');
  const chosen = document.querySelector('.mx-opt.active span');
  if (note) note.textContent = chosen ? chosen.textContent : '';
  gEl('btnMxCreate').textContent = how === 'now' ? 'Charge now' : (how === 'every' ? 'Create subscription' : 'Create sale');
}

function mxOpenTerminal(amount) {
  if (typeof switchView === 'function') switchView('send');
  if (typeof setSendMode === 'function') setSendMode('request');
  if (window.mobileLayout) window.mobileLayout.open('send', 'POS');
  const box = gEl('reqAmount');
  if (!box) return;
  if (amount > 0) { box.value = String(amount); const go = gEl('btnRequest'); if (go) go.click(); }
  else box.focus({ preventScroll: true });
}

async function mxCreate() {
  const title = gEl('mxTitle').value.trim();
  const units = paymentUnits(gEl('mxPrice').value);
  const price = units / 1e8;
  if (!title) { gSay('mxStatus', 'Enter a description.', true); return; }
  if (!units) { gSay('mxStatus', 'Enter a positive price with up to eight decimal places.', true); return; }
  gSay('mxStatus', '');
  if (goods.how === 'now') { mxOpenTerminal(price); return; }
  const picked = goods.how === 'file' ? gEl('mxFile').files[0] : null;
  if (goods.how === 'file' && !picked) { gSay('mxStatus', 'Choose the file to sell.', true); return; }
  if (picked && picked.size > 64 * 1024 * 1024) { gSay('mxStatus', 'This file is larger than 64 MB.', true); return; }
  const go = gEl('btnMxCreate');
  if (go.disabled || state.openingWallet) return;
  const {signal} = _activitySession;
  go.disabled = true;
  try {
    const extra = id => {
      if (goods.how !== 'held') return 0;
      const field = gEl(id), text = field.value;
      if (field.validity.badInput) throw Error('Invalid deposit or bond.');
      if (!text || /^0+(\.0+)?$/.test(text)) return 0;
      const amount = paymentUnits(text);
      if (!amount) throw Error('Enter a deposit or bond with up to eight decimal places.');
      return amount / 1e8;
    };
    const as_name = (typeof state !== 'undefined' && state.myUsername) || null;
    let made;
    if (picked) {
      // the file is sealed, proven and stored before the link exists; the wallet asks first, with the storage price
      gSay('mxStatus', 'Sealing the file and storing it on the network…');
      const base64 = await gFileBase64(picked);
      if (signal.aborted) return;
      made = await walletCore('sale_offer_download', {title, amount_usdm:price, hours:72, name:picked.name, base64, as_name});
    } else {
      made = await walletCore('sale_offer', {
        title, amount_usdm: price,
        hours: goods.how === 'every' ? 0 : (Number(gEl('mxDays').value) || 72),
        period_hours: goods.how === 'every' ? (Number(gEl('mxEvery').value) || 720) : 0,
        deposit_usdm: extra('mxDeposit'), bond_usdm: extra('mxBond'),
        as_name,
      });
    }
    if (signal.aborted) return;
    if (made?.amount_atomic !== units || !isSale(made.link)) throw Error('Cannot verify the created sale and price.');
    goods.link = made.link;
    gEl('mxLink').value = made.link;
    gEl('mxLinkTitle').textContent = (made.period ? 'Subscription: ' : (made.download ? 'Download link: ' : 'Payment link: ')) + made.title + ', ' + gUsd(made.amount_atomic)
      + (made.period ? ' per period. Share it with your subscribers.' : (made.download ? '. Share it with your buyers; each one receives the file automatically.' : '. Share it with your buyer.'));
    gEl('mxLinkBox').style.display = '';
    // the form steps aside: what is left on the screen is the one thing to do next
    document.querySelector('.mx-newsale').classList.add('created');
    gSay('mxStatus', made.short ? '' : 'Tip: register a @username in Settings for shorter links.');
    renderSales();
    goodsWatch();
  } catch (e) { if (!signal.aborted) gSay('mxStatus', gWhy(e), true); }
  if (!signal.aborted) go.disabled = false;
}

async function mxShare() {
  if (!goods.link) return;
  try {
    if (navigator.share) { await navigator.share({ text: goods.link }); return; }
  } catch (_) { return; /* the share sheet was closed */ }
  gSay('mxStatus', (await gCopy(goods.link)) ? 'Link copied.' : 'Select the link below and copy it.');
}

async function renderSales() {
  const read = ++sellerRead;
  const box = gEl('goodsSales');
  if (!box) return;
  let held = [];
  let offers = [];
  try { held = await gList('seller'); } catch (_) { held = []; }
  try { offers = (await walletCore('sale_offers')).offers || []; } catch (_) { offers = []; }
  // a relay's pickups are drawn in their own list; a deposit is said on its sale's row
  let pickups = { pickups: [] };
  let deposits = {};
  try { pickups = await walletCore('sale_pickups'); } catch (_) { pickups = { pickups: [] }; }
  try { deposits = await walletCore('sale_deposits'); } catch (_) { deposits = null; }
  // the carriers whose delivery emails this build accepts as proof of delivery (none until a release lists them)
  let carriers = [];
  try { carriers = (await walletCore('sale_carriers')).carriers || []; } catch (_) { carriers = []; }
  if (read !== sellerRead || pendingClaims.size || goodsFieldInUse('goodsSales')) return;
  const held_for_relay = new Set((pickups.pickups || []).map((x) => x.id));
  held = held.filter((p) => !held_for_relay.has(p.id));
  box.textContent = '';
  // an offer nobody has paid for yet: the same title and price are not already among the held sales
  // a download stays listed however many buyers paid: one link sells the file to every buyer
  const waiting = offers.filter(o => o.download || !held.some(p => p.title === o.title &&
    goodsUnits(p.amount) !== null && goodsUnits(p.amount) === goodsUnits(o.amount_atomic)));
  if (!held.length && !waiting.length) {
    const e = gNode('div', 'goods-empty');
    e.append(gNode('b', null, 'No sales yet'), gNode('span', null, 'Create a sale and share its payment link. Orders appear here when a buyer pays.'));
    box.appendChild(e);
    return;
  }
  for (const p of held) {
    if (p.kind === 'sub') {
      const plan = claimPlan([p]);
      const terms = plan ? ' · Expected ' + gUsd(plan.net) + ' after a ' + gUsd(plan.fees) + ' fee' : '';
      box.appendChild(gRow({...p, status: p.locked ? 'Subscription in escrow' : 'Subscription pending',
        when: (p.deadline_passed ? 'Period started · credit unverified' : 'Due ' + gWhen(p.deadline_ms)) + terms}, [], null));
      continue;
    }
    if (p.kind === 'key') {
      const plan = claimPlan([p]);
      const terms = plan ? 'Expected ' + gUsd(plan.net) + ' after a ' + gUsd(plan.fees) + ' fee. ' : '';
      box.appendChild(gRow({...p, status: p.locked ? 'Download in escrow' : 'Payment pending',
        when: terms + 'Seller credit and file delivery unverified.'}, [], null));
      continue;
    }
    if (p.kind === 'bond') {
      const bond = {...p, title: (p.title || 'Sale') + ': delivery bond', status: p.locked ? 'Bond locked' : 'Bond pending',
        pill: p.locked ? 'good' : '', when: 'return requires buyer confirmation'};
      box.appendChild(gRow(bond, [], saleClaimField(p,bond)));
      continue;
    }
    const dep = deposits?.[p.id];
    const due = depositUnits(dep?.amount_exact, dep?.amount_atomic);
    const paid = depositUnits(dep?.received_exact, dep?.received_atomic);
    // The deposit is separate from escrow. Never promote the whole sale.
    const depNote = !claimReplyOk(deposits) ? ' · deposit check unavailable' : !dep ? '' :
      !claimReplyOk(dep) || !due || paid === null ? ' · deposit status unavailable' :
      ' · deposit ' + gUsd(due) + (paid > due ? ' amount mismatch' : paid < due ? ' pending' :
        dep.final === true && dep.amount_exact === String(due) &&
        dep.received_exact === dep.amount_exact && dep.final_exact === dep.amount_exact &&
        Number.isSafeInteger(dep.received_parts) && dep.received_parts > 0 ? ' final' : ' detected, finality unverified');
    const view = Object.assign({}, p, p.locked
      ? { status: 'Escrow detected', pill: 'warn', when: 'Escrow finality unverified. Buyer confirmation authorizes a claim.' + depNote }
      : { status: 'Payment pending', pill: '', when: 'Waiting for escrow. Do not ship yet.' + depNote });
    const field = saleClaimField(p,view);
    // the doorstep: name the parcel before it ships, then hand over the carrier's own "delivered" email as proof
    const fields = field ? [field] : [];
    if (p.locked && carriers.length) {
      fields.push({ summary: 'Add the tracking number', placeholder: 'Tracking number', label: 'Send to buyer', run: async (code) => {
        if (!code) return 'Enter the carrier\'s tracking number.';
        const out = await walletCore('sale_shipped', { id: p.id, tracking: code });
        return 'Tracking number ' + out.tracking + ' sent. The buyer accepts it on their Wallet page; ship once this page says they did.';
      } });
      fields.push({ summary: 'Prove delivery with the carrier\'s email (' + carriers.join(', ') + ')', file: '.eml,message/rfc822', label: 'Send proof', run: async (eml) => {
        if (!eml) return 'Choose the delivery email you saved from the carrier (.eml).';
        await walletCore('sale_delivered', { id: p.id, base64: await gFileBase64(eml) });
        goodsWatch();
        return 'Proof sent. The buyer\'s wallet checks it and releases your payment.';
      } });
    }
    box.appendChild(gRow(view, [['Cancel sale', async () => {
      const out = await walletCore('sale_call_off', { id: p.id });
      if (out.sent) return 'Sale cancelled. The buyer is refunded automatically.';
      await gCopy(out.code);
      return 'Sale cancelled. Refund code for the buyer: ' + out.code;
    }]], fields));
  }
  for (const o of waiting) {
    box.appendChild(gRow({ title: o.title, amount: o.amount_atomic, status: o.download ? 'Listed' : 'Awaiting buyer', pill: o.download ? 'good' : '',
      when: o.download ? 'share the link; every buyer receives the file automatically' : 'share the payment link' },
      [['Copy link', async () => ((await gCopy(o.link)) ? 'Link copied.' : o.link)]], null));
  }
}

// ── the wallets talk: read the private letters and act on them, while there is something to wait for ───────
async function goodsSyncOnce() {
  const {signal} = _activitySession;
  let said = [];
  let waiting = [];
  try {
    const r = await walletCore('sale_sync');
    if (signal.aborted) return;
    said = (r && r.events) || [];
    waiting = (r && r.waiting) || [];
  } catch (_) { return; }
  if (said.length) {
    const line = said[said.length - 1];
    gSay('goodsSellerNews', line);
    gSay('goodsBuyerNews', line);
  } else if (waiting.length) {
    // an order that is not moving says why, in the words of the step that is waiting
    const why = 'Waiting: ' + waiting[0];
    gSay('goodsSellerNews', why);
    gSay('goodsBuyerNews', why);
  }
  // ⛔ THE BACKGROUND REDRAW NEVER TAKES A FIELD OUT FROM UNDER SOMEONE (lane site's finding, 2026-11-10: these three
  //    lists are rebuilt from nothing, so a redraw every 6 s closed the field a merchant was typing a tracking number
  //    into and lost what was typed). While a field in one of the lists has the cursor or holds typed text, the lists
  //    stand as they are; the news line above still updates, and the lists are redrawn on the first sync after.
  if (goodsFieldInUse('goodsPurchases', 'goodsSales', 'mxPickups')) return;
  renderPurchases();
  if (typeof state !== 'undefined' && state.view === 'merchant') { renderSales(); renderTools(); }
}
// Is someone using a field inside one of these lists: the cursor is in it, or it holds text they typed?
function goodsFieldInUse(...ids) {
  const fields = 'input:not([type=checkbox]):not([type=radio]):not([type=button]):not([type=hidden]), textarea, select';
  for (const id of ids) {
    const box = gEl(id);
    if (!box) continue;
    const a = document.activeElement;
    if (a && box.contains(a) && a.matches(fields)) return true;
    for (const f of box.querySelectorAll('input:not([type=checkbox]):not([type=radio]):not([type=button]):not([type=hidden]), textarea')) {
      if (f.value !== f.defaultValue && f.value !== '') return true;
    }
  }
  return false;
}

// Keep in step for a while after anything was started, and whenever the Wallet or Merchant page is open.
function goodsWatch() {
  goods.until = Date.now() + 10 * 60 * 1000;
  goodsSyncOnce();
}

// ── the pickup relay: one switch on the Merchant page, and the parcels this wallet holds ───────────────────
async function renderTools() {
  if (!gEl('mxRelayState')) return;
  let r = { on: false, pickups: [] };
  try { r = await walletCore('sale_pickups'); } catch (_) { r = { on: false, pickups: [] }; }
  gEl('mxRelayState').textContent = r.on ? 'on' : 'off';
  gEl('mxRelayToggle').textContent = r.on ? 'Turn off' : 'Turn on';
  gEl('mxRelayRow').toggleAttribute('data-on', !!r.on);
  const box = gEl('mxPickups');
  box.textContent = '';
  for (const p of r.pickups || []) {
    const view = { title: p.title || 'Parcel', amount: p.amount, locked: p.holding, deadline_passed: false,
      status: p.holding ? 'Holding' : 'Awaiting parcel', pill: p.holding ? 'good' : '',
      when: p.holding ? 'your bond returns when the buyer picks up' : 'pickup by ' + gWhen(p.deadline_ms) };
    const buttons = p.holding || !p.ready ? [] : [['Parcel received', async () => {
      await walletCore('sale_parcel_received', { id: p.id });
      renderTools();
      return 'You are holding this parcel. Your bond is locked until pickup.';
    }, true]];
    box.appendChild(gRow(view, buttons, null));
  }
}

async function mxRelayToggle() {
  const on = gEl('mxRelayState').textContent !== 'on';
  try { await walletCore('sale_relay_set', { on }); gSay('mxToolsStatus', ''); } catch (e) { gSay('mxToolsStatus', gWhy(e), true); }
  renderTools();
}

function loadMerchant() { renderSales(); renderTools(); goodsWatch(); }

// ── proof of income: one switch in Settings; live figures, and a proof whenever the owner asks ───────────────
// OFF unless its owner turned it on, and off again every time the wallet opens: the wallet's core holds the switch in
// memory and refuses the income figures and the proof while it is off, so nothing about income is worked out by default.
const income = { on: false };

// Site hosting (MonerousD Veil): what this wallet's own node holds, read from that node. A local read; nothing is sent.
async function veilHostRefresh() {
  const el = gEl('settingsVeilHost');
  if (!el) return;
  try {
    const h = await walletCore('node_rpc', { path: '/veil/host', body: '' });
    const mb = (n) => (Number(n) / (1024 * 1024)).toFixed(Number(n) < 10 * 1024 * 1024 ? 1 : 0) + ' MB';
    el.textContent = Number(h.budget) > 0
      ? h.sites + (Number(h.sites) === 1 ? ' site, ' : ' sites, ') + mb(h.used) + ' of ' + mb(h.budget)
      : 'not hosting yet';
  } catch (_) { el.textContent = '—'; }
}

async function incomeRefresh() {
  veilHostRefresh();
  const box = gEl('incomeBox');
  if (!box) return;
  try { income.on = !!(await walletCore('proof_tags_state')).on; } catch (_) { income.on = false; }
  const on = income.on;
  gEl('settingsIncomeState').textContent = on ? 'on' : 'off';
  gEl('settingsIncomeToggle').textContent = on ? 'Turn off' : 'Turn on';
  box.hidden = !on;
  if (!on) return;
  try {
    const live = await walletCore('proof_tags_income');
    gEl('incomeTotal').textContent = gUsd(live.total_atomic);
    gEl('incomeCount').textContent = live.payments + (live.payments === 1 ? ' payment' : ' payments') + ' received and held';
    const latest = gEl('incomeLatest');
    latest.textContent = '';
    for (const p of live.latest || []) latest.appendChild(gNode('span', null, '+' + gUsd(p.amount)));
    gEl('btnIncomeProof').disabled = !(live.payments > 0);
  } catch (e) { gSay('incomeStatus', gWhy(e), true); }
}

async function incomeToggle() {
  gSay('incomeStatus', '');
  gEl('incomeForm').hidden = true;
  try { await walletCore('proof_tags_set', { on: !income.on }); }
  catch (e) { gSay('settingsIncomeNote', 'Proof of income stays off: ' + gWhy(e), true); return; }
  incomeRefresh();
}

async function incomeMake() {
  const context = gEl('incomeContext').value.trim();
  const key = gEl('incomeVerifierKey').value.trim();
  if (!context) { gSay('incomeStatus', 'Enter a reference, so the proof cannot be reused elsewhere.', true); return; }
  if (key && !/^[0-9a-fA-F]{64}$/.exec(key)) { gSay('incomeStatus', 'Invalid verifier key. Leave it empty for a proof anyone can verify.', true); return; }
  gSay('incomeStatus', 'Generating proof…');
  try {
    const bundle = await walletCore('proof_tags_make', { verifier_key: key || 'public', context });
    const text = JSON.stringify(bundle);
    const copied = await gCopy(text);
    const count = (bundle.parts || []).reduce((n, p) => n + ((p.notes || []).length), 0);
    gSay('incomeStatus', gUsd(bundle.total_atomic) + ' in ' + count + (count === 1 ? ' payment' : ' payments') + ' (individual amounts stay private), '
      + Math.ceil(text.length / 1024) + ' KB. ' + (copied ? 'Copied: paste it to whoever asked.' : 'Copying was blocked: try again.')
      + (key ? ' Only that verifier can rely on it.' : ' Anyone you send it to can check it.'));
  } catch (e) { gSay('incomeStatus', gWhy(e), true); }
}

async function incomeKey() {
  const label = gEl('incomeLabel').value.trim();
  if (!label) { gSay('incomeCheckStatus', 'Enter a name for who you are checking.', true); return; }
  try {
    const made = await walletCore('proof_tag_verifier_key', { label });
    await gCopy(made.verifier_key);
    gSay('incomeCheckStatus', 'Your key is copied: send it to them. Keep the name, you need it to check their proof.');
  } catch (e) { gSay('incomeCheckStatus', gWhy(e), true); }
}

async function incomeCheck() {
  let bundle = null;
  try { bundle = JSON.parse(gEl('incomeToCheck').value.trim()); } catch (_) { bundle = null; }
  if (!bundle || typeof bundle !== 'object') { gSay('incomeCheckStatus', 'Paste the proof they sent.', true); return; }
  gSay('incomeCheckStatus', 'Checking…');
  try {
    const r = await walletCore('proof_tags_check', { bundle, label: gEl('incomeLabel').value.trim() || 'anyone' });
    gSay('incomeCheckStatus', 'Valid: ' + gUsd(r.total_atomic) + ' in ' + r.notes + (r.notes === 1 ? ' payment' : ' payments')
      + ' to their address, for "' + r.context + '". Your own node confirms ' + r.confirmed + ' of ' + r.notes + ' of them on the chain.');
  } catch (e) { gSay('incomeCheckStatus', 'Not valid: ' + gWhy(e), true); }
}

// ── Settings: a switch that LOOKS on when it is on ─────────────────────────────────────────────────────────
// The page's own code writes each setting's state as words ("on", "off — not private") and labels the button with the
// action ("Turn off"). Read that state and draw the button as a switch, so what is on is seen at a glance.
function settingsSwitches() {
  for (const [stateId, buttonId] of [['settingsOpsecState', 'settingsOpsecToggle'], ['settingsSupportState', 'settingsSupportToggle'], ['settingsIncomeState', 'settingsIncomeToggle']]) {
    const said = gEl(stateId);
    const button = gEl(buttonId);
    if (!said || !button) continue;
    const row = button.closest('.settings-row');
    const sync = () => {
      const on = /^on\b/i.exec(said.textContent.trim()) !== null;
      button.classList.add('switch');
      button.setAttribute('role', 'switch');
      button.setAttribute('aria-checked', on ? 'true' : 'false');
      if (row) row.dataset.on = on ? '1' : '0';
    };
    new MutationObserver(sync).observe(said, { childList: true, characterData: true, subtree: true });
    sync();
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const on = (id, fn) => { const e = gEl(id); if (e) e.addEventListener('click', fn); };
  // paying a link from the Pay box: a link in "Pay to" is read first instead of being sent as an address
  const to = gEl('sendTo');
  if (to) to.addEventListener('input', goodsToChanged);
  const send = gEl('btnSend');
  if (send) send.addEventListener('click', (e) => {
    if (!isLink(gEl('sendTo').value)) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    goodsReviewLink();
  }, true);
  on('btnGoodsPay', goodsPayLink);
  on('btnMxCreate', mxCreate);
  on('btnMxShare', mxShare);
  on('btnMxAnother', () => {
    document.querySelector('.mx-newsale').classList.remove('created');
    gEl('mxLinkBox').style.display = 'none';
    gEl('mxTitle').value = '';
    gEl('mxPrice').value = '';
    if (gEl('mxFile')) gEl('mxFile').value = '';
    gSay('mxStatus', '');
    gEl('mxTitle').focus();
  });
  on('btnMxCopy', async () => gSay('mxStatus', (await gCopy(goods.link)) ? 'Link copied.' : 'Select the link below and copy it.'));
  for (const b of document.querySelectorAll('.mx-opt')) b.addEventListener('click', () => mxHow(b.dataset.how));
  on('mxRelayToggle', mxRelayToggle);
  on('settingsIncomeToggle', incomeToggle);
  on('btnIncomeProof', () => { const f = gEl('incomeForm'); f.hidden = !f.hidden; if (!f.hidden) gEl('incomeContext').focus(); });
  on('btnIncomeMake', incomeMake);
  on('btnIncomeKey', incomeKey);
  on('btnIncomeCheck', incomeCheck);
  incomeRefresh();
  settingsSwitches();
  renderPurchases();
  // live: Settings' income figures while that page is open; the wallets' letters while something is being waited for
  const nav = gEl('nav');
  if (nav) nav.addEventListener('click', (e) => {
    const item = e.target.closest('.nav-item');
    if (item && item.dataset.view === 'settings') setTimeout(incomeRefresh, 0);
    if (item && item.dataset.view === 'wallet') setTimeout(renderPurchases, 0);
  });
  setInterval(() => {
    if (document.visibilityState !== 'visible' || typeof state === 'undefined') return;
    if (income.on && state.view === 'settings') incomeRefresh();
    if (state.view === 'merchant' || state.view === 'wallet' || (goods.until && Date.now() < goods.until)) goodsSyncOnce();
  }, 6000);
  try {
    const T = window.__TAURI__;
    if (T && T.event) T.event.listen('checkout:link', (evt) => goodsOpenLink(String(evt.payload || '')));
    if (T) walletCore('checkout_pending_link').then((link) => { if (link) goodsOpenLink(link); }).catch(() => {});
  } catch (_) {}
});
