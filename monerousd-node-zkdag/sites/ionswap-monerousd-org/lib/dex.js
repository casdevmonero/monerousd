// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: BUSL-1.1 (see LICENSE in this directory; Apache-2.0 from 2029-12-01)
//
// lib/dex.js — what the token, NFT and pool pages share (2026-11-10).
//
// HOW TRADING WORKS ON THIS CHAIN. There is no pooled contract holding everyone's tokens. A seller RESTS AN ORDER: an
// authorisation over a note that stays in the seller's own wallet, offering one lot at one price. A buyer FILLS it, and
// the chain settles both sides in one transaction. An order nobody filled never touches the chain, and the chain never
// shows who made or took one. (Pools, where anyone adds liquidity and takes its own out, are specified in
// docs/IONSWAP-POOLS-SPEC-20261110.md and are not on the chain yet; nothing here pretends otherwise.)
//
// These pages hold no key and build no proof. Every action is asked of the MoneroUSD wallet that frames the page
// (`window.monerousd`, lib/wallet-bridge.js); the wallet shows the cost in dollars in its own sheet and acts.
//
// TWO-PARTY-REVIEWED: a front-end module, not a test. Its second party is the wallet that frames it; that crossing is
// exercised with the real wallet and real nodes (scratchpad/net/dex.py), never inside this file.
import { ask, esc, coinDot } from './native.js';
import * as market from './market.js';

export const USDM = '0'.repeat(48);
export const UNIT = 100000000; // every token has 8 decimals; an NFT is ONE atomic unit
const SLOW = 180000; // a call the user confirms in the wallet's sheet waits for the user and for the proof
const READ = 25000;

export const isTag = (s) => /^[0-9a-f]{48}$/i.test(String(s || ''));
export const short = (tag) => String(tag || '').slice(0, 6) + '…' + String(tag || '').slice(-4);

// ── what the wallet holds and can name ──────────────────────────────────────────────────────────────────────
// Each entry: { tag, atomic, symbol, name, kind: 'coin' | 'token' | 'nft' | 'unknown', card }.
export async function holdings() {
  const r = await ask('assets', {}, READ);
  return (r && Array.isArray(r.assets) ? r.assets : []).map((a) => ({ ...a, tag: String(a.tag).toLowerCase(), atomic: Number(a.atomic) || 0 }));
}
export const find = (list, tag) => list.find((a) => a.tag === String(tag).toLowerCase()) || null;
export const label = (a) => (a && a.symbol ? a.symbol : a ? 'asset ' + String(a.tag).slice(0, 6) + '…' : '?');
export const amountText = (a, atomic) => (a && a.kind === 'nft' ? (Number(atomic) >= 1 ? '1 (the only one)' : '0') : (Number(atomic) / UNIT).toLocaleString('en-US', { maximumFractionDigits: 8 }));

// A card is the line an asset's creator shares. The wallet recomputes the asset's tag from the card's own facts, so a
// name is only ever shown under the tag it truly belongs to. Returns { tag, symbol, name, kind, card }.
export const addCard = (card) => ask('assetCard', { card: String(card || '').trim() }, READ);

// ── creating ────────────────────────────────────────────────────────────────────────────────────────────────
// The chain's price for creating one asset of this kind ('token' or 'nft'), read from the wallet's own node.
// `artBytes`: the size of the picture the creation puts on the chain; the answer's `fee_atomic` includes its kilobytes,
// and it also states `picture_kb_fee_atomic` (one kilobyte's price) and `art_max_bytes` (the largest picture kept).
export const createFee = (symbol, kind = 'token', artBytes = 0) => ask('createFee', { symbol, kind, artBytes }, READ);
export const create = (p) => ask('createToken', p, SLOW);
export const send = (asset, to, atomic) => ask('sendAsset', { asset, to, atomic }, SLOW);

// ── the book ────────────────────────────────────────────────────────────────────────────────────────────────
// `buy` is the asset received, `pay` the asset spent; `budget` is in atomic units of `pay`. The whole lattice (64 price
// levels) is read: an NFT priced at a few dollars rests far above the levels a cheap token uses.
const ALL = { fromLevel: 0, span: 64 };
// The token and NFT pages use the full quoted amount as their floor.
// A single order must be able to deliver it without any other trades.
function bookUnits(n) {
  const s = typeof n === 'string' || typeof n === 'bigint' || Number.isSafeInteger(n) ? String(n) : '';
  if (!/^[1-9]\d{0,19}$/.test(s) || BigInt(s) > 0xffffffffffffffffn) throw Error('Invalid order amount.');
  return s;
}
export function bookAmount(n) {
  const digits = bookUnits(n).padStart(9,'0');
  return (digits.slice(0,-8)+'.'+digits.slice(-8)).replace(/0+$/, '').replace(/\.$/, '');
}
export async function quote(buy, pay, amount) {
  const budget = bookUnits(amount);
  const q = await ask('swapQuote', { assetA:buy, assetB:pay, budget, oneOrder:true, ...ALL }, READ);
  if (q?.liquidity === false) return q;
  if (q?.liquidity !== true || q.rungs !== 1 || BigInt(bookUnits(q.total_in)) > BigInt(budget))
    throw Error('Cannot verify a single order for this amount.');
  return {...q, total_in:bookUnits(q.total_in), total_out:bookUnits(q.total_out)};
}
// All book pages use the same single-order receipt. Admission is a
// submission result. The wallet separately observes final settlement.
export async function fill(buy, pay, amount, minimum) {
  const budget = bookUnits(amount), minOut = bookUnits(minimum);
  const r = await ask('swapExecute', {assetA:buy, assetB:pay, budget, minOut, oneOrder:true, ...ALL}, SLOW);
  const cash = pay === USDM ? budget : buy === USDM ? minOut : '0';
  if (r?.complete !== true || r.planned_rungs !== 1 || r.settled_rungs !== 1 ||
      !Array.isArray(r.refused) || r.refused.length || Object.hasOwn(r,'error') || Object.hasOwn(r,'reason') ||
      (r.ok !== undefined && r.ok !== true) || (r.queued !== undefined && r.queued !== false) ||
      (r.status !== undefined && r.status !== 'OK') || r.paid_atomic !== budget || r.received_atomic !== minOut ||
      r.total_in !== Number(budget) || r.total_out !== Number(minOut) ||
      r.app_fee_atomic !== String(BigInt(cash) * 25n / 10000n))
    throw Error('Cannot verify this order. Check your wallet before placing another.');
  return r;
}
export const depth = (give, get) => ask('bookDepth', { assetA: give, assetB: get, ...ALL }, READ);

export async function height() {
  const r = await ask('getHeight', {}, READ);
  const i = (r && r.info) || r || {};
  return Number(i.height != null ? i.height : i.blue_score != null ? i.blue_score : i.count) || 0;
}
// How long a resting order stays open, in blocks. The wallet rounds it up to the chain's public expiry grid, so an
// order carries no distinctive term.
export const OPEN_FOR_BLOCKS = 40000;

// Rest ONE order: give exactly `lot` of `give`, to be paid `pay` of `get`. The wallet rounds both down onto the chain's
// public grid (at most a tenth of a percent). The order needs a note of EXACTLY the lot: see `setAside`.
export async function rest(give, get, lot, pay) {
  const h = await height();
  return ask('orderPost', { give, get, lot: Math.floor(lot), pay: Math.floor(pay), expires: h + OPEN_FOR_BLOCKS }, SLOW);
}
// Cut a note of exactly `lot` by sending it to this wallet's own address (the order then rests on that note). Sending
// that same note to yourself again later is how an order is withdrawn: nobody can refuse or delay it.
export async function setAside(asset, lot) {
  // `self`: the wallet fills in its own address, so this page is never told one
  return send(asset, 'self', Math.floor(lot));
}
export const NO_EXACT_NOTE = /no note of exactly this lot size/i;

// The chain's value grid, mirrored for DISPLAY only (the wallet snaps for real): a value keeps 11 significant bits.
export function onGrid(v) {
  v = Math.floor(Number(v) || 0);
  if (v <= 0) return 0;
  const bits = Math.floor(Math.log2(v)) + 1;
  if (bits <= 11) return v;
  const cut = 2 ** (bits - 11);
  return Math.floor(v / cut) * cut;
}

// ── small pieces of page ────────────────────────────────────────────────────────────────────────────────────
export const dot = (a) => {
  const s = label(a);
  const hue = a && a.tag ? parseInt(String(a.tag).slice(0, 6), 16) % 360 : 24;
  if (a && a.kind === 'coin' && (a.symbol === 'USDm' || a.symbol === 'SAT')) return coinDot(a.symbol);
  const id = a && /^[0-9a-f]{64}$/i.test(String(a.id || '')) ? a.id : a && /^[0-9a-f]{64}$/i.test(String(a.token || '')) ? a.token : '';
  const tag = a && isTag(a.tag) ? a.tag : '';
  return '<span class="coin" data-logo-id="' + esc(String(id).toLowerCase()) + '" data-logo-tag="' + esc(String(tag).toLowerCase()) + '" style="background:radial-gradient(circle at 30% 25%, hsl(' + hue + ' 90% 72%), hsl(' + hue + ' 75% 48%) 60%, hsl(' + hue + ' 80% 22%))">' + esc(s.slice(0, 1).toUpperCase()) + '</span>';
};
// ── A TOKEN'S OWN PICTURE, FROM THE CHAIN (user 2026-11-19: "the picture i uploaded for the token logo never uploaded on chain";
// MEASURED: it had — CAS's record says has_art and the node serves its 6,417-byte JPEG — but every token icon here was a drawn
// letter). Every icon `dot` draws is filled, once it is on the page, with the picture the chain recorded at the token's
// creation (lib/market.js `picture`: through the wallet's own node, or the node behind this page). The letter stays where the
// chain holds no picture. A picture never changes (bound by digest), so each is read once a visit.
const logoIds = new Map(); // tag -> id (or '' when the chain names none)
async function logoUrl(id, tag) {
  let k = String(id || '');
  if (!k && tag) {
    if (!logoIds.has(tag)) { try { const r = await market.asset(tag); logoIds.set(tag, r && r.found && r.id ? String(r.id).toLowerCase() : ''); } catch (_) { return ''; } }
    k = logoIds.get(tag);
  }
  return k ? market.picture(k) : '';
}
function fillLogos() {
  document.querySelectorAll('span.coin[data-logo-id]:not([data-logo-read]),span.coin[data-logo-tag]:not([data-logo-read])').forEach((el) => {
    const id = el.dataset.logoId || '', tag = el.dataset.logoTag || '';
    if (!id && !tag) return;
    el.dataset.logoRead = '1';
    logoUrl(id, tag).then((url) => { if (url && el.isConnected) { el.style.background = 'center / cover no-repeat url("' + url + '")'; el.textContent = ''; } }).catch(() => { /* the letter stays */ });
  });
}
if (typeof MutationObserver !== 'undefined' && typeof document !== 'undefined') new MutationObserver(fillLogos).observe(document.documentElement, { childList: true, subtree: true });
export function copyButton(text, words) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = 'ghost';
  b.textContent = words || 'Copy';
  b.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(text); b.textContent = 'Copied'; } catch (_) { b.textContent = 'Select the text and copy it'; }
    setTimeout(() => { b.textContent = words || 'Copy'; }, 1600);
  });
  return b;
}
// A price for ONE token: cents are too coarse for a token worth a fraction of one.
export const price = (v) => (v == null || !isFinite(v) ? '—' : v >= 1 ? '$' + v.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) : '$' + Number(v.toPrecision(4)).toLocaleString('en-US', { maximumFractionDigits: 10 }));
export const errText = (e) => {
  const m = String((e && e.message) || e || '');
  if (/USER_DECLINED/.test(m)) return 'You cancelled in the wallet. Nothing moved.';
  return m.replace(/^Error:\s*/, '');
};
export const params = () => new URLSearchParams((location.hash.split('?')[1] || ''));
