// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
// =========================================================================================
// MonerousD Wallet V2 — frontend controller (clean-room, PQ / ZK-DAG / WHIR shape).
// The UI keeps NO balance cache and NO stored ledger state: every value is read FRESH from the
// Rust core, which runs the PQ crypto in-process and talks to the user's own node (loopback
// :27780). A browser-preview HTTP path lets the design render without the Tauri shell.
// =========================================================================================

const IN_TAURI = !!(window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke);
const NODE_URL = 'http://127.0.0.1:27780';

// ── Asset identity in the UI ──────────────────────────────────────────────────────────────────────────
// The wallet is multi-asset: a note carries a hidden tag saying WHICH asset it is, and the backend reports
// spendable totals per tag. USDm is the all-zero tag, which is why every note sealed before tags existed
// reads as USDm with no migration.
const USDM_ASSET_TAG_HEX = '0'.repeat(48);
// ⛔ THE HTML-SINK CLASS (2026-10-05, ecosystem scanner row "HTML sink fed by an unescaped value"): every value that can
// carry outside text — a @name, a swap id, an address, an asset label, a node reply, an error message — is escaped by
// `escapeHtml` or cast by `Number(…)` BEFORE it reaches innerHTML; `settingsLine` is the one row helper (both cells
// escaped); `sanitizeHtml` is a REAL DOM sanitizer (allowlisted tags, no on* / srcdoc / javascript: / non-image data:)
// used at the composite sinks as the second layer. In this wallet an injected script would reach every wallet command.
function escapeHtml(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
// ⭐ ADOPTABLE A2 + A3 (user 2026-10-24: "every cost is shown in dollars before the user acts … no action can lose funds
// without a plain-language warning first"): the ONE confirmation every value-moving call awaits before it invokes. It
// draws each line's dollar value (or says plainly that no dollar price exists), the network fee and the warning, and
// resolves true only on Confirm; Cancel, Escape or a click outside resolve false and the caller moves nothing. Focus
// starts on Cancel, so a repeated Enter never confirms a payment. Every value is escaped (one helper, escapeHtml).
// The chain charges no base transfer fee today (params.rs has none); the approved flat $0.001 (spec §12, §BR-14)
// changes this one constant when it lands.
const NETWORK_FEE_USD = 0.001; // §BR-14: the flat network fee, into the chain's pools
const WARN_IRREVERSIBLE = 'This cannot be undone: a payment on MonerousD is final, with no chargeback and no recovery from a wrong address.';
// a sub-cent amount (the $0.001 network fee) shows its third decimal, never a rounded "$0.00"
function usdText(v) { const n = Number(v); const sub = n > 0 && n < 0.01; return '$' + n.toLocaleString('en-US', { minimumFractionDigits: sub ? 3 : 2, maximumFractionDigits: sub ? 3 : 2 }); }
// A COST is shown rounded UP to the shown precision: what the user is charged never exceeds what the dialog said (0.25 % of
// $2.50 is $0.00625 — shown $0.007, never $0.006). Amounts received keep usdText's ordinary rounding.
function usdCostText(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) return 'No dollar price available';
  // Ceil the decimal quote itself. A fixed epsilon can erase tiny fees
  // or round a charge just above a cent boundary down to the lower cent.
  if (n === 0) return '$0.00';
  const digits = n <= 0.009 ? 3 : 2;
  const { significant, power } = paymentDecimal(String(n));
  const shift = power + digits;
  const divisor = 10n ** BigInt(Math.max(0, -shift));
  const scaled = BigInt(significant) * 10n ** BigInt(Math.max(0, shift));
  const quote = ((scaled + divisor - 1n) / divisor).toString().padStart(digits + 1, '0');
  return '$' + BigInt(quote.slice(0, -digits)).toLocaleString('en-US') + '.' + quote.slice(-digits);
}
// SEND-DOLLARS-EXACT (lane eco, 2026-12-07): a USDm amount IS dollars, so a confirmation shows it to its last digit (always at least
// the cents, at most USDm's eight places): what you send, the fee and the total then add up on screen. MEASURED (fd13 lap 16f,
// ui-live-send-max): Max sent 29.999 USDm and the dialog read "You send $30.00 · Network fee $0.001 · Total $30.00".
function usdExactText(v) { const n = Math.round(Number(v) * 1e8) / 1e8; return '$' + n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 8 }); }
// Asset transfers quote their USDm cost for the selected inputs.
// ⭐ §BR-12 — the wallet's own interface fee, shown in dollars before the user acts (paid to the wallet's publisher with
// the other app fees in one ordinary transfer each week; the same action through another app pays none).
const APP_FEE_DETAIL = 'goes to the wallet\'s publisher with your other app fees, once a week';
function appFeeLine(label, usd) { return { label, usd, detail: APP_FEE_DETAIL, cost: true }; }
function feeLine(spends) { const n = spends == null ? 1 : Number(spends); return { label: n > 1 ? 'Network fee (' + n + ' × $0.001)' : 'Network fee', usd: NETWORK_FEE_USD * n, cost: true }; }
// A live dollar price for an asset the wallet can price (BTC, XMR), else null — the dialog then says so, never a guess.
async function assetUsdPrice(asset) {
  try { const p = await walletCore('wallet_asset_price', { asset }); const u = Number(p && p.usd); return u > 0 ? u : null; }
  catch (_) { return null; }
}
// ⭐ PRICE-INSTANT (lane o1, 2026-12-02; user that day: "imagine opening metamask and having to wait for dollar prices to show up"):
// a held coin's dollars never wait on that coin's own chain. MEASURED before (run 27, `ui-live-*-holding`; app.js `coinHolding`):
// the card wrote its dollars only after `wallet_<coin>_holding` returned (the coin's chain read through Tor, seconds), and every
// open started blank. Now: the PRICE is the chain's mark read from this wallet's own node once a minute per coin, shared by every
// card (one read in flight per coin); the AMOUNT before the chain answers, and the price before the node answers, are the last
// ones this wallet saw on this network (owner-approved storage: ~/.claude/hooks/user-approved-local-storage.txt `app.js:heldRemember`,
// `app.js:priceRemember`). Each is replaced the moment its source answers. Five amounts per saved wallet and network. A send never reads
// them: its confirmation re-reads the chain and the mark (`wallet_<coin>_send_quote`).
// DIGITAL-CASH-PRIVACY-REVIEWED: public prices and this device's own amounts, kept on this device only.
const _px = {};
function priceRemembered(ticker) {
  try { const v = JSON.parse(localStorage.getItem('musd.px.' + ticker) || 'null'); return v && Number(v.usd) > 0 ? Number(v.usd) : null; } catch (_) { return null; }
}
function priceRemember(ticker, usd) { try { localStorage.setItem('musd.px.' + ticker, JSON.stringify({ usd, at: Date.now() })); } catch (_) { /* private mode: this session only */ } }
// Only the open id reported by the core can select a remembered amount.
// Never assign a legacy device-wide amount to whichever wallet opens first.
function heldKey(id, session = state.holdings) {
  return session && typeof session.owner === 'string' && /^[0-9a-f]{16}$/.test(session.owner) &&
    /^(testnet|mainnet)$/.test(session.net) ? 'musd.held.' + session.net + '.' + session.owner + '.' + id : null;
}
function heldRemembered(id) {
  const key = heldKey(id);
  if (!key) return null;
  try { const v = JSON.parse(localStorage.getItem(key) || 'null'); return Number.isFinite(v?.amt) && v.amt >= 0 ? v.amt : null; } catch (_) { return null; }
}
function heldRemember(id, amt) {
  const key = heldKey(id);
  if (!key || !Number.isFinite(amt) || amt < 0) return;
  try { localStorage.setItem(key, JSON.stringify({ amt, at: Date.now() })); } catch (_) { /* private mode: this session only */ }
}
// All native cards share one read per coin per open session. Old reads
// finish in their own slot, even when the same wallet has since reopened.
function holdingCurrent(session) {
  return !!session && session === state.holdings && session.net === state.net;
}
function readHolding(key, force, ttl, render) {
  const session = state.holdings;
  if (!holdingCurrent(session)) return Promise.resolve(null);
  const slot = session.reads[key] || (session.reads[key] = {});
  if (slot.read) return slot.read;
  if (!force && state[key] && Date.now() - slot.at < ttl) return Promise.resolve(state[key]);
  slot.read = render(session).then(h => {
    if (!holdingCurrent(session)) return null;
    if (h) slot.at = Date.now();
    // Keep open forms tied to the same read that just painted Home.
    // A failed read must also clear the earlier spendable amount.
    for (const f of document.querySelectorAll('.amt-field[data-ticker]:not([data-tag])')) {
      if (AMT_HOLDING[f.dataset.ticker]?.[0] === key) amtAvail(f);
    }
    return h;
  }).finally(() => { slot.read = null; });
  return slot.read;
}
// The chain's dollars per `ticker`: the remembered one at once, the node's within one read (one in flight, reused for a minute).
function coinPrice(ticker) {
  const p = _px[ticker] || (_px[ticker] = { usd: priceRemembered(ticker), at: 0, inflight: null, read: false });
  if (p.inflight) return p.inflight;
  if (p.at && Date.now() - p.at < 60000) return Promise.resolve(p.usd);
  p.inflight = walletCore('wallet_asset_price', { asset: ticker })
    .then((r) => { const u = Number(r && r.usd); if (u > 0) { p.usd = u; p.at = Date.now(); priceRemember(ticker, u); } return p.usd; })
    .catch(() => p.usd)
    .finally(() => { p.read = true; p.inflight = null; });
  return p.inflight;
}
// What a holding card's dollar line says for `amt` of `ticker`: the dollars when any price is known, live progress while the first
// read is out, and a plain statement once the node has answered with no mark — never a blank.
function holdingUsdLine(ticker, amt) {
  const p = _px[ticker];
  if (p && p.usd != null) return usdText(Number(amt || 0) * p.usd);
  if (p && !p.read) return 'Reading the dollar price…';
  return 'No dollar price on the chain yet';
}
// Paint a holding card from what is known NOW, then from each source as it answers: the amount (remembered, then the chain's) and the
// price (remembered, then the node's). `read` is the coin's own holding read; returns its answer (or throws its error).
async function paintHolding(o, read) {
  const session = state.holdings;
  const n = (v) => Number(v || 0).toLocaleString(undefined, { maximumFractionDigits: o.digits });
  let amt = o.known != null ? o.known : (o.scanPending ? null : heldRemembered(o.id));
  if (amt != null && o.known == null) o.amtEl.textContent = n(amt) + ' ' + o.ticker;
  const paintUsd = () => {
    if (!holdingCurrent(session) || amt == null) return;
    o.usdEl.textContent = holdingUsdLine(o.ticker, amt);
    // TOTAL-USD: this row's own dollars, handed to the total (null while the coin has no price: named, never guessed)
    const p = _px[o.ticker];
    if (typeof setTotalPart === 'function') setTotalPart(o.id, p && p.usd != null ? Number(amt) * p.usd : null, Number(amt) > 0);
  };
  coinPrice(o.ticker).then(paintUsd);
  paintUsd();
  let h;
  try {
    h = await read();
  } catch (e) {
    // A late price cannot turn a failed balance read back into a dollar total.
    amt = null;
    throw e;
  }
  if (!holdingCurrent(session)) return null;
  amt = Number(h[o.key] || 0);
  heldRemember(o.id, amt);
  o.amtEl.textContent = n(h[o.key]) + ' ' + o.ticker;
  paintUsd();
  // COIN-SHELF: a coin that holds or is receiving anything stands under "Your coins"
  if (typeof shelveCoin === 'function') shelveCoin(o.id, amt, Number(h['arriving_' + o.key] || 0) + Number(h.arriving_sats || 0));
  return h;
}

// ⭐ TOTAL-USD (lane o1, 2026-12-02; user that day: "the value of of all assets whether held, usdm, tokens etc should show up as the total
// balance in the amount of dollars"): the hero's big figure is EVERYTHING this wallet holds, in dollars — USDm at a dollar each, every
// held coin at the chain's mark (`coinPrice`), SAT and any priced token at their last price — summed from the same figures each row
// shows (one source: each painter hands its own row's dollars here, so the total can never disagree with the rows under it). A holding
// with no dollar price yet is named beside the label, never guessed. `#homeBalance` stays the USDm figure, on its own line under it.
// DIGITAL-CASH-PRIVACY-REVIEWED: this wallet's own holdings times public prices, painted on this device only.
const _totalParts = new Map(); // key -> { usd: number|null }
function setTotalPart(key, usd, held) {
  if (!held) _totalParts.delete(key); else _totalParts.set(key, { usd: usd == null || !Number.isFinite(Number(usd)) ? null : Number(usd) });
  paintTotal();
}
function paintTotal() {
  const el = document.getElementById('homeTotal');
  if (!el) return;
  let sum = 0, unpriced = 0, any = false;
  for (const p of _totalParts.values()) { any = true; if (p.usd == null) unpriced++; else sum += p.usd; }
  const note = document.getElementById('homeTotalNote');
  if (_totalParts.get('usdm')?.usd === null) {
    el.textContent = '$—';
    if (note) note.textContent = ' · checking balance';
    return;
  }
  if (note) note.textContent = unpriced ? ' · ' + unpriced + ' holding' + (unpriced === 1 ? '' : 's') + ' not priced yet' : '';
  if (!any) return;
  el.textContent = usdText(sum);
}

// ⭐ AMOUNT-BOX (lane o1, 2026-12-02; user that day: "add a "max" button to the amount boxes for all assets that allows you to send the
// max for that asset minus fees" · "add a usd conversion for sending held assets so they can send in usd instead of entering 0.01" ·
// "the amount spendable should also show the live usd value" · "the wallet should be able to send your max usdm balance"). ONE amount
// box for every asset, built by `amountBox` and driven by one page-level handler, so every send, swap and provide form behaves the same:
//   • the coin box keeps its form's own id (every form reads it as before); a ⇅ flip swaps in a DOLLAR box whose figure is turned into
//     the coin amount at the chain's own price as the person types (rounded DOWN to the coin's last digit, never more than they typed);
//   • under it, live, "≈ $…" of what is typed, and "Spendable N COIN ≈ $…" of what is held, at the coin's own text size, not a footnote;
//   • Max uses max_send_atomic for USDm, SAT and tokens. The send quote names the fee for just the notes used. Small notes
//     that cannot pay their own fee stay in the wallet. For a held coin use
//     `wallet_coin_max` (its own chain's fee rule — holdings.rs `coin_max_blocking`). The send's own confirmation still re-reads every cost.
// One balance and at most one send quote, or one native maximum per press.
const AMT_DIGITS = { USDm: 8, SAT: 8, BTC: 8, XMR: 12, ETH: 9, SOL: 9, ZEC: 8 };
const AMT_NAMES = { USDm: 'USDm', SAT: 'SAT', BTC: 'Bitcoin', XMR: 'Monero', ETH: 'Ether', SOL: 'SOL', ZEC: 'Zcash' };
const AMT_HOLDING = { BTC: ['btcHolding', 'spendable_btc'], XMR: ['xmrHolding', 'spendable_xmr'], ETH: ['eth', 'spendable_eth', 18], SOL: ['sol', 'spendable_sol'], ZEC: ['zec', 'spendable_zec'] };
function amtDigits(t, purpose) {
  return (purpose === 'send' && AMT_HOLDING[t]?.[2]) || AMT_DIGITS[t] || 8;
}
const FLIP_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 4v14m0 0-3-3m3 3 3-3M17 20V6m0 0-3 3m3-3 3 3" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
function amtText(v, d) { const s = Number(v || 0).toFixed(d); return s.indexOf('.') < 0 ? s : s.replace(/0+$/, '').replace(/\.$/, ''); }
function amountBox(o) {
  const t = o.ticker, d = amtDigits(t, o.purpose || 'send'), usdm = t === 'USDm';
  return '<div class="amt-field' + (usdm ? ' amt-dollars' : '') + '" data-ticker="' + t + '" data-purpose="' + (o.purpose || 'send') + '">' +
    '<div class="amt-box">' +
      '<input class="amt-input amt-coin" id="' + o.id + '" type="number" min="0" step="' + (1 / Math.pow(10, d)).toFixed(d) + '" inputmode="decimal" placeholder="' + (o.placeholder || '0.00') + '" aria-label="Amount in ' + t + '">' +
      '<input class="amt-input amt-usd" type="number" min="0" step="0.01" inputmode="decimal" placeholder="0.00" aria-label="Amount in US dollars" hidden>' +
      '<span class="amt-unit">' + t + '</span>' +
      '<button class="amt-max" type="button" title="The most you can ' + (o.purpose === 'swap' ? 'swap' : 'send') + ', after its fees">Max</button>' +
    '</div>' +
    '<div class="amt-foot">' +
      (usdm ? '' : '<button class="amt-flip" type="button" title="Enter the amount in dollars">' + FLIP_SVG + '<span class="amt-alt">≈ $0.00</span></button>') +
      '<span class="amt-avail">Reading what you hold…</span>' +
    '</div>' +
  '</div>';
}
function amtPriceNow(t) {
  if (t === 'USDm') return 1;
  if (t === 'SAT') { const e = typeof _heldPx !== 'undefined' && _heldPx.get('SAT'); return e && e.usd != null ? e.usd : null; }
  const p = _px[t]; return p && p.usd != null ? p.usd : null;
}
function amtPrice(t) {
  if (t === 'USDm') return Promise.resolve(1);
  // SAT: the held list's own cached price (`heldUsdPer`), else one market read that fills that same cache
  if (t === 'SAT') {
    const now = amtPriceNow('SAT');
    return now != null ? Promise.resolve(now) : earnSatUsdMarket().then((u) => { if (u != null) _heldPx.set('SAT', { usd: u, at: Date.now(), busy: false }); return u; });
  }
  return coinPrice(t);
}
function satTagHex() {
  if (_satStatus && _satStatus.sat_tag_hex) return _satStatus.sat_tag_hex;
  const m = window.__ASSET_SYMBOLS || {}; return Object.keys(m).find((k) => m[k] === 'SAT') || null;
}
// Total assets can include reserved inputs. Only max_send_atomic sums the
// selectable non-cash notes. An absent entry in that map means none.
function selectableAsset(b, tag) {
  if (!verifiedHomeRead(b) || !b.assets_atomic || !b.max_send_atomic) return null;
  const key = tag || satTagHex();
  if (!key) return null;
  const held = b.assets_atomic[key] ?? 0, available = b.max_send_atomic[key] ?? 0;
  if (![held, available].every(n => Number.isSafeInteger(n) && n >= 0) || available > held) return null;
  if (!tag && b.spendable_sat_atomic !== undefined && b.spendable_sat_atomic !== String(available)) return null;
  return available;
}
// The Send form and Home use one ordered balance read. An asset's symbol
// never determines its units when a directory tag is present.
function paintSendAvailable(b, field = document.getElementById('sendAmountField')) {
  const line = field?.querySelector('.amt-avail');
  if (!line) return;
  const {tag, ticker} = field.dataset;
  const cash = !tag && ticker === 'USDm', nft = tag && field.classList.contains('amt-nft');
  const units = cash ? (verifiedHomeRead(b) ? b.atomic : null) : selectableAsset(b, tag);
  if (units == null || (nft && units > 1)) {
    line.dataset.max = '';
    line.textContent = 'Checking spendable balance…';
  } else if (line.dataset.max !== '1') {
    const amount = atomicDecimal(units, nft ? 0 : 8);
    const px = !tag && ticker === 'SAT' ? amtPriceNow(ticker) : null;
    line.innerHTML = 'Spendable <b>' + escapeHtml(amount + ' ' + ticker) + '</b>' +
      (px == null ? '' : ' <span class="amt-avail-usd">≈ ' + escapeHtml(usdText(Number(amount) * px)) + '</span>');
  }
}
// The most one send (or swap) of `t` moves after its fees: { max, feeUsd, pieces }.
// Max and approval must price the same selection. The core chooses the notes
// again at approval. Never use the Max result to authorize a later send.
async function quotedAssetFee(b, tag, atomic, verifiedCharge = null) {
  const unit = tag === 'USDM' ? NETWORK_FEE_USD : b?.asset_send_fee_usdm;
  const perInput = unit === 0 ? 0 : paymentUnits(String(unit));
  if (typeof unit !== 'number' || perInput === null || !Number.isFinite(b.usdm) || b.usdm < 0 ||
      !Number.isSafeInteger(atomic) || atomic < 1) throw new Error('Cannot verify the network fee.');
  const q = verifiedCharge ? verifiedCharge.network_quote :
    await walletCore('wallet_asset_send_quote', { asset_tag_hex: tag, atomic });
  if (!walletReplyOk(q) || q.asset !== tag || q.atomic !== atomic || !Number.isSafeInteger(q.pieces) || q.pieces < 1 || q.pieces > atomic ||
      !Number.isSafeInteger(q.max_fee_atomic) || q.max_fee_atomic !== perInput * q.pieces) {
    throw new Error('Cannot verify the network fee.');
  }
  return q;
}
async function amtMax(t, purpose, tag) {
  if (t === 'USDm' || t === 'SAT' || tag) {
    const b = await walletCore('wallet_balance');
    // each note the send spends pays its own network fee: what Max leaves behind IS those fees
    if (!tag && t === 'USDm') {
      // A leftover note is not a fee. Bind the quote to the exact payable
      // amount and require a lossless round trip through the Send control.
      const units = b?.max_send_atomic?.['0'.repeat(48)];
      if (!verifiedHomeRead(b) || !Number.isSafeInteger(units) || units < 0 || units > b.atomic) {
        throw Error('Cannot verify the spendable USDm amount.');
      }
      if (units === 0) return { max: 0 };
      const text = atomicDecimal(units, 8);
      if (paymentUnits(text) !== units) throw Error('The send amount cannot be entered exactly.');
      const q = await quotedAssetFee(b, 'USDM', units);
      if (q.max_fee_atomic > b.atomic - units) throw Error('The balance changed. Check Max again.');
      return { max: Number(text), text, notes: q.pieces, feeAtomic: q.max_fee_atomic };
    }
    // SAT and every token: nothing of the asset is held back (its network fee is paid in USDm, SAT-PRIV's fee stamp), and the send moves
    // across all their notes (ANY-AMOUNT): everything held
    const atomic = selectableAsset(b, tag);
    if (atomic == null) throw Error('Cannot verify the spendable asset balance.');
    if (!atomic) return { max: 0 };
    if (purpose !== 'send') return { max: atomic / 1e8 };
    const text = atomicDecimal(atomic, 8);
    if (paymentUnits(text) !== atomic) throw Error('The asset amount cannot be entered exactly.');
    const q = await quotedAssetFee(b, tag || 'SAT', atomic).catch(() => { throw new Error('Cannot verify the network fee.'); });
    return { max: Number(text), text, feeAtomic: q.max_fee_atomic, notes: q.pieces };
  }
  const btcSwap = t === 'BTC' && purpose === 'swap';
  const target = btcSwap ? state.btcSwapTo : null;
  const kind = btcSwap && target && target !== 'USDm' ? 'pool' : purpose === 'swap' ? 'swap' : 'send';
  const r = await walletCore('wallet_coin_max', { coin: t, purpose: kind });
  if (btcSwap && target !== state.btcSwapTo) throw new Error('Swap destination changed. Check Max again.');
  if (purpose === 'send' || btcSwap) {
    const d = amtDigits(t, purpose);
    const exact = v => typeof v === 'string' && /^(0|[1-9]\d{0,38})$/.test(v) && BigInt(v) < (1n << 128n);
    if (r?.coin !== t || r.purpose !== purpose || r.atomic_unit !== '1' + '0'.repeat(d) ||
        !exact(r.max_units) || !exact(r.fee_units) || (r.max_units !== '0' && r.fee_units === '0')) {
      throw new Error('The network amount or fee is inconsistent.');
    }
    const text = atomicDecimal(r.max_units, d);
    return { max: Number(text), text, feeUsd: r.fee_usd, feeText: atomicDecimal(r.fee_units, d) };
  }
  return { max: Number(r.max || 0), feeUsd: r.fee_usd, fee: Number(r.fee || 0), pieces: r.pieces_n };
}
function amtFieldOf(node) { return node && node.closest ? node.closest('.amt-field') : null; }
function amtLeaveMax(f) { const av = f.querySelector('.amt-avail'); if (av && av.dataset.max === '1') { av.dataset.max = ''; amtAvail(f); } }
function amtAlt(f) {
  const t = f.dataset.ticker, alt = f.querySelector('.amt-alt');
  if (!alt) return;
  const coin = parseFloat(f.querySelector('.amt-coin').value || '0'), px = amtPriceNow(t);
  if (f.dataset.mode === 'usd') alt.textContent = '≈ ' + (f.querySelector('.amt-coin').value || '0') + ' ' + t;
  else alt.textContent = px == null ? 'No dollar price yet' : '≈ ' + usdText((coin || 0) * px);
  const flip = f.querySelector('.amt-flip');
  if (flip) flip.disabled = px == null;
}
function readAtomic128(text) {
  if (typeof text !== 'string' || !/^(0|[1-9]\d{0,38})$/.test(text)) return null;
  const n = BigInt(text);
  return n < (1n << 128n) ? n : null;
}
// The spendable line and the review use the same exact holding. A rounded
// coin total may include incoming funds and cannot authorize a payment.
function holdingUnits(ticker, places) {
  const key = AMT_HOLDING[ticker]?.[0], h = key && state[key];
  if (h?.coin !== ticker || h.atomic_unit !== '1' + '0'.repeat(places)) return null;
  return readAtomic128(h.spendable_atomic);
}
async function amtAvail(f) {
  const t = f.dataset.ticker, el = f.querySelector('.amt-avail');
  if (!el || el.dataset.max === '1') return;
  const session = state.holdings, tag = f.dataset.tag;
  const current = () => el.dataset.max !== '1' && t === f.dataset.ticker &&
    tag === f.dataset.tag && session === state.holdings && f.isConnected;
  const show = (amount, value) => {
    if (!current()) return;
    const px = tag || t === 'USDm' ? null : amtPriceNow(t);
    el.innerHTML = 'Spendable <b>' + escapeHtml(amount + ' ' + t) + '</b>' +
      (px == null ? '' : ' <span class="amt-avail-usd">≈ ' + escapeHtml(usdText(value * px)) + '</span>');
    amtAlt(f);
  };
  try {
    // Show the exact native amount even if the price is still loading.
    // A late price must use the latest balance for both displayed units.
    if (!tag && AMT_HOLDING[t]) {
      const native = () => {
        if (!current()) return;
        const places = amtDigits(t, 'send'), units = holdingUnits(t, places);
        if (units == null) { el.textContent = 'Checking spendable balance…'; return; }
        const amount = atomicDecimal(units, places);
        show(amount, Number(amount));
      };
      native();
      await amtPrice(t);
      native();
      return;
    }
    el.textContent = 'Checking spendable balance…';
    const result = await renderUsdBalance();
    if (current() && result?.read === _balancePaint && f.id !== 'sendAmountField') paintSendAvailable(result.balance, f);
  } catch (_) { if (current()) el.textContent = ''; }
}
function amtInit(f) {
  if (f.dataset.init === '1') return;
  f.dataset.init = '1';
  if (state.amtUsd && f.dataset.ticker !== 'USDm') amtSetMode(f, 'usd');
  if (f.id !== 'sendAmountField') amtAvail(f);
}
function amtSetMode(f, mode) {
  const coin = f.querySelector('.amt-coin'), usd = f.querySelector('.amt-usd'), unit = f.querySelector('.amt-unit'), t = f.dataset.ticker;
  if (mode === 'usd' && amtPriceNow(t) == null) mode = 'coin';
  f.dataset.mode = mode;
  coin.hidden = mode === 'usd'; usd.hidden = mode !== 'usd';
  unit.textContent = mode === 'usd' ? 'USD' : t;
  if (mode === 'usd') { const px = amtPriceNow(t), c = parseFloat(coin.value || ''); usd.value = c > 0 && px ? (c * px).toFixed(2) : ''; }
  amtAlt(f);
}
document.addEventListener('input', (ev) => {
  const f = amtFieldOf(ev.target);
  if (!f) return;
  const t = f.dataset.ticker, d = amtDigits(t, f.dataset.purpose);
  if (ev.target.classList.contains('amt-usd')) {
    // dollars typed: the coin box gets the coin amount at the chain's price, rounded DOWN, and its own listeners run (quotes, gates)
    const px = amtPriceNow(t);
    const coin = f.querySelector('.amt-coin');
    coin.value = dollarsToCoin(ev.target.value, px, d);
    amtLeaveMax(f);
    coin.dispatchEvent(new Event('input', { bubbles: true }));
    return;
  }
  if (ev.target.classList.contains('amt-coin')) {
    // the person typed over a Max: the line goes back to what they hold (Max's own fill is a synthetic event and keeps its line)
    if (ev.isTrusted) amtLeaveMax(f);
    amtAlt(f);
  }
});
document.addEventListener('click', async (ev) => {
  const btn = ev.target.closest && ev.target.closest('.amt-max, .amt-flip');
  const f = amtFieldOf(btn);
  if (!btn || !f) return;
  ev.preventDefault();
  if (btn.classList.contains('amt-flip')) {
    const to = f.dataset.mode === 'usd' ? 'coin' : 'usd';
    state.amtUsd = to === 'usd';
    amtSetMode(f, to);
    (to === 'usd' ? f.querySelector('.amt-usd') : f.querySelector('.amt-coin')).focus();
    return;
  }
  const t = f.dataset.ticker, d = AMT_DIGITS[t] || 8, el = f.querySelector('.amt-avail'), coin = f.querySelector('.amt-coin');
  const tag = f.dataset.tag, purpose = f.dataset.purpose, network = state.net;
  const session = _activitySession;
  if (state.openingWallet) return;
  const revision = _paymentRevision, original = coin.value;
  const current = () => f.isConnected && revision === _paymentRevision && coin.value === original && state.net === network && f.dataset.ticker === t &&
    f.dataset.tag === tag && f.dataset.purpose === purpose && el.dataset.max === '1';
  btn.disabled = true; btn.classList.add('busy');
  el.dataset.max = '1'; el.textContent = 'Working out the most you can ' + (f.dataset.purpose === 'swap' ? 'swap' : 'send') + ' after fees…';
  try {
    const m = await amtMax(t, purpose, tag);
    if (session !== _activitySession) return;
    if (!current()) { if (f.isConnected) amtLeaveMax(f); return; }
    if (!(m.max > 0)) { el.textContent = 'Nothing to ' + (f.dataset.purpose === 'swap' ? 'swap' : 'send') + ' once the network fee is paid'; return; }
    coin.value = m.text ?? amtText(m.max, d);
    if (f.dataset.mode === 'usd') { const px = amtPriceNow(t); f.querySelector('.amt-usd').value = px ? (m.max * px).toFixed(2) : ''; }
    coin.dispatchEvent(new Event('input', { bubbles: true }));
    const px = amtPriceNow(t);
    const fee = m.notes ? ' · Network fee up to ' + usdAtomicText(m.feeAtomic) + ' in USDm for ' + m.notes + (m.notes === 1 ? ' note' : ' notes')
      : m.feeUsd != null && Number(m.feeUsd) > 0 ? ' · ' + usdCostText(m.feeUsd) + ' in network fees' : '';
    el.innerHTML = 'Max <b>' + escapeHtml((m.text ?? amtText(m.max, d)) + ' ' + t) + '</b>' +
      (px != null && t !== 'USDm' ? ' <span class="amt-avail-usd">≈ ' + escapeHtml(usdText(m.max * px)) + '</span>' : '') + escapeHtml(fee) +
      (m.feeText ? escapeHtml(' · Network fee up to ' + m.feeText + ' ' + t) : '') +
      (m.pieces ? escapeHtml(' · ' + m.pieces + ' standard piece' + (m.pieces === 1 ? '' : 's')) : '');
  } catch (e) {
    if (session !== _activitySession) return;
    if (current()) el.textContent = 'Could not read the most you can send. ' + String((e && e.message) || e).slice(0, 140);
    else if (f.isConnected) amtLeaveMax(f);
  } finally {
    if (session === _activitySession || f.id !== 'sendAmountField') {
      btn.disabled = false;
      btn.classList.remove('busy');
    }
  }
});
// every amount box the page draws is set up the moment it appears (forms are drawn into panels on demand)
new MutationObserver((muts) => {
  for (const m of muts) for (const n of m.addedNodes) {
    if (n.nodeType !== 1) continue;
    if (n.classList && n.classList.contains('amt-field')) amtInit(n);
    else if (n.querySelectorAll) n.querySelectorAll('.amt-field').forEach(amtInit);
  }
}).observe(document.documentElement, { childList: true, subtree: true });
// the boxes already in the page are set up once this whole file has run (`state` and the readers below it exist by then)
queueMicrotask(() => document.querySelectorAll('.amt-field').forEach(amtInit));

// ⭐ COIN-SHELF (lane o1, 2026-12-02; user that day: "make the supported native assets collapsable so it looks more clean and when a user
// wants to receive a new coin they can simply tap the arrow"). The coins this wallet holds or is receiving stand under "Your coins"; every
// other supported coin sits in ONE "Add a coin" row (their logos stacked), opened by its arrow (Phantom's and Rainbow's shape: what you
// hold first, the rest one tap away). A coin's place is what it holds: the remembered amount places it before any read answers
// (`heldRemembered`), each holding read moves it (`paintHolding` → `shelveCoin`). A coin moves UP at once (its money arriving is the
// news); it moves DOWN only when the person is not acting on it (its panel is empty), so a Send or a Receive is never pulled out from
// under them. Nothing is stored: open or shut lasts this session. Bounded: five coins, a handful of DOM moves a read.
const COIN_SHELF = [
  { id: 'btc', name: 'Bitcoin', logo: 'assets/coins/BTC.svg' },
  { id: 'xmr', name: 'Monero', logo: 'assets/coins/XMR.svg' },
  { id: 'eth', name: 'Ether', logo: 'assets/coins/ETH.svg' },
  { id: 'sol', name: 'SOL', logo: 'assets/coins/SOL.svg' },
  { id: 'zec', name: 'Zcash', logo: 'assets/coins/ZEC.svg' },
];
const _shelfHeld = {}; // id -> true (holds or is receiving) | false (holds nothing) | absent (not known yet)
// THE ONE RULE: which coins stand up and which sit in the "Add a coin" list, in the shelf's own order. `busy(id)` names a coin the
// person is acting on and `isUp(id)` where it stands now: a busy coin that stands up stays up.
function coinShelfSplit(held, busy, isUp) {
  const up = [], down = [];
  for (const c of COIN_SHELF) ((held[c.id] === true || (busy(c.id) && isUp(c.id))) ? up : down).push(c.id);
  return { up, down };
}
function coinItem(id) { return document.querySelector('.coin-item[data-coin="' + id + '"]'); }
function coinPanelBusy(id) { const it = coinItem(id); const p = it && it.querySelector('[id$="Panel"]'); return !!(p && p.innerHTML.trim()); }
function placeCoinItems(box, ids) {
  ids.forEach((id, i) => { const it = coinItem(id); if (it && box.children[i] !== it) box.insertBefore(it, box.children[i] || null); });
}
function setCoinShelfOpen(open) {
  const more = document.getElementById('coinsMore'), list = document.getElementById('coinsMoreList'), inner = document.getElementById('coinsMoreInner');
  if (!more || !list || !inner) return;
  more.setAttribute('aria-expanded', String(open));
  list.classList.toggle('open', open);
  inner.inert = !open;
}
function applyCoinShelf() {
  const up = document.getElementById('coinsHeld'), inner = document.getElementById('coinsMoreInner'), more = document.getElementById('coinsMore');
  if (!up || !inner || !more) return;
  const s = coinShelfSplit(_shelfHeld, coinPanelBusy, (id) => { const it = coinItem(id); return !!(it && it.parentNode === up); });
  placeCoinItems(up, s.up);
  placeCoinItems(inner, s.down);
  up.hidden = s.up.length === 0;
  more.hidden = s.down.length === 0;
  if (!s.down.length) setCoinShelfOpen(false);
  const names = s.down.map((id) => COIN_SHELF.find((c) => c.id === id).name);
  const list = names.length > 1 ? names.slice(0, -1).join(', ') + ' or ' + names[names.length - 1] : (names[0] || '');
  document.getElementById('coinsMoreTitle').textContent = s.up.length ? 'Add a coin' : 'Add your first coin';
  document.getElementById('coinsMoreSub').textContent = list + ' · under your own keys';
  const stack = document.getElementById('coinsMoreStack'), want = s.down.join(',');
  if (stack && stack.dataset.coins !== want) {
    stack.dataset.coins = want;
    stack.innerHTML = s.down.map((id, i) => '<img src="' + COIN_SHELF.find((c) => c.id === id).logo + '" alt="" width="28" height="28" style="--i:' + i + '">').join('');
  }
}
// What a holding read learned: holds or is receiving anything → up.
function shelveCoin(id, amt, arriving) {
  const was = _shelfHeld[id];
  _shelfHeld[id] = Number(amt) > 0 || Number(arriving) > 0;
  applyCoinShelf();
  // HELD-NOTICE (2026-12-02; user that day: "held assets/tokens etc should appear automatically in a noticeable way"): a coin that
  // was known to hold nothing and now holds or is receiving something rises into "Your coins" with a glow the eye catches once
  if (was === false && _shelfHeld[id]) {
    const it = coinItem(id);
    if (it) { it.classList.remove('coin-arrived'); void it.offsetWidth; it.classList.add('coin-arrived'); setTimeout(() => it.classList.remove('coin-arrived'), 2600); }
  }
}
// Open the "Add a coin" list when another part of the page needs one of its coins shown.
function showShelfCoin(id) { const it = coinItem(id); if (it && it.closest('#coinsMoreInner')) setCoinShelfOpen(true); }
function initCoinShelf() {
  for (const c of COIN_SHELF) {
    try { localStorage.removeItem('musd.held.' + c.id); } catch (_) {}
    const r = heldRemembered(c.id);
    if (r != null) _shelfHeld[c.id] = r > 0;
  }
  const more = document.getElementById('coinsMore');
  if (more && !more.dataset.wired) {
    more.dataset.wired = '1';
    more.addEventListener('click', () => setCoinShelfOpen(more.getAttribute('aria-expanded') !== 'true'));
  }
  applyCoinShelf();
}
function resetNativeHoldings() {
  resetBorrowPositions();
  posReset();
  setPosCart(0);
  if (_presenting) dismissCard(); else _tapPayToken++;
  document.getElementById('payMsg').textContent = '';
  const previous = state.holdings;
  clearTimeout(previous?.homeTimer);
  clearTimeout(previous?.balanceTimer);
  state.holdings = null;
  for (const id of ['delegateStatus','delegateList','delegateValidators','delegateAvail']) {
    document.getElementById(id)?.replaceChildren();
  }
  for (const id of ['delegateAmount','delegateValidator']) {
    const input = document.getElementById(id);
    if (input) input.value = '';
  }
  for (const id of ['homeConn','homeStatus','mtbBlock','mtbNetLabel']) {
    const el = document.getElementById(id);
    if (el) { el.textContent = '—'; el.title = ''; }
  }
  resetPotOrders();
  earnBalanceRead++;
  stakeAction = null;
  for (const id of ['stakeStatus','claimStatus','earnStakePending']) document.getElementById(id).textContent = '';
  for (const id of ['earnStaked','earnYieldUsd','earnClaimable','earnApr']) document.getElementById(id).textContent = '—';
  document.getElementById('stakeAmount').value = '';
  for (const id of ['btnUnstake','btnClaimReward']) document.getElementById(id).disabled = true;
  document.getElementById('stakeAvail').textContent = 'Spendable: —';
  _satWhole = {notes:[], usdm:0};
  wholeNoteRead++;
  satSale = null;
  document.getElementById('btnSatGo').disabled = false;
  for (const id of ['satAmount','satPayout']) document.getElementById(id).value = '';
  for (const id of ['satRows','satReceive']) document.getElementById(id).replaceChildren();
  for (const id of ['satWholeNotes','earnWholeNotes']) {
    const box = document.getElementById(id);
    if (box) { box.replaceChildren(); box.classList.add('hidden'); }
  }
  document.getElementById('earnHeld').textContent = '';
  stopEarnPoll();
  _lpHeroSeq++;
  _earnRead++;
  pendingEarnExit = null;
  earnExitReview = null;
  state.earnPositions = [];
  for (const id of ['lpHeroMine','lpHeroFees','earnPositionRows','earnRows','earnFlight']) {
    document.getElementById(id)?.replaceChildren();
  }
  earnPreview++;
  state.myUsername = null;
  for (const id of ['homeAddress', 'recvQr', 'recvUsername', 'myUsernameBox', 'dcHolder']) {
    document.getElementById(id)?.replaceChildren();
  }
  document.getElementById('recvName').hidden = true;
  document.getElementById('recvClaimName').hidden = true;
  document.getElementById('myUsernameBox').style.display = 'none';
  document.getElementById('btnCopyAddr').disabled = true;
  for (const { id } of COIN_SHELF) {
    const key = AMT_HOLDING[id.toUpperCase()][0];
    delete state[key];
    delete _shelfHeld[id];
    _totalParts.delete(id);
    for (const part of ['Amt', 'Sub', 'Usd', 'Panel']) document.getElementById(key + part)?.replaceChildren();
  }
  setCoinShelfOpen(false);
  applyCoinShelf();
}
async function openNativeHoldings() {
  const session = _activitySession, net = state.net;
  const saved = await walletCore('wallet_saved').catch(() => null);
  if (session !== _activitySession || net !== state.net) return false;
  state.holdings = { net, owner:saved?.open, reads:{} };
  initCoinShelf();
  return true;
}
// SF1 (AGENTS.md §2 SELF-FUNDING): the wallet's 0.25 % swap fee on a held coin's swap, in dollars before the swap, taken in the SAT the
// first leg buys (never a payment on the coin's own chain). A quote without the line (a swap to USDm) owes none.
function pushAppFee(lines, q) {
  if (q && q.app_fee_usd != null) lines.push(appFeeLine('Wallet swap fee (0.25 %, taken in SAT)', q.app_fee_usd));
}

function confirmCost({ title, lines, warning, confirmLabel, signal, trade = false }) {
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const prevFocus = document.activeElement;
    const back = document.createElement('div');
    back.className = 'confirm-backdrop';
    const rows = (lines || []).map((l) => '<div class="confirm-row"><span>' + escapeHtml(l.label) + '</span><b>' +
      (l.usdAtomic != null ? escapeHtml(l.exact ? usdAtomicText(l.usdAtomic) : '$' + potDecimal(l.usdAtomic)) : l.usd != null && isFinite(l.usd) ? escapeHtml(l.cost ? usdCostText(l.usd) : l.exact ? usdExactText(l.usd) : l.estimate ? usdEstimateText(l.usd) : usdText(l.usd)) : 'No dollar price available') + '</b></div>' +
      (l.detail ? '<div class="confirm-detail">' + escapeHtml(l.detail) + '</div>' : '') +
      (l.validator ? '<div class="confirm-detail confirm-validator">Validator ' + escapeHtml(l.validator) + '</div>' : '') +
      (l.recipient ? '<div class="confirm-payee">Recipient<bdi dir="ltr" class="confirm-recipient" tabindex="0" aria-label="Full recipient">' +
        escapeHtml(l.recipient) + '</bdi></div>' : '')).join('');
    const body = trade || lines?.some(line=>line.recipient)
      ? '<div class="confirm-payment' + (trade ? ' confirm-trade' : '') + '" role="region" aria-label="Payment details" tabindex="0">' + rows + '</div>'
      : rows;
    back.innerHTML = '<div class="confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="confirmCostTitle" aria-describedby="confirmCostWarning">' +
      '<h3 id="confirmCostTitle">' + escapeHtml(title) + '</h3>' + body +
      '<p class="confirm-warning' + (String(warning || '').length > 220 ? ' is-clamped' : '') + '" id="confirmCostWarning">⚠ ' + escapeHtml(warning) + '</p>' +
      // CONFIRM-FITS: a long warning (an update's notes) starts collapsed with Read more; expanded it scrolls inside the dialog, and
      // the buttons below it stay on screen at any window size (styles.css .confirm-dialog)
      (String(warning || '').length > 220 ? '<button type="button" class="confirm-more" data-more="1">Read more</button>' : '') +
      '<div class="confirm-actions"><button type="button" class="btn btn-ghost" data-confirm="no">Cancel</button>' +
      '<button type="button" class="btn btn-primary" data-confirm="yes">' + escapeHtml(confirmLabel || 'Confirm') + '</button></div></div>';
    const close = (yes) => {
      if (!back.isConnected) return;
      signal?.removeEventListener('abort', cancel);
      document.removeEventListener('keydown', onKey, true);
      back.remove();
      if (!signal?.aborted && prevFocus?.focus) prevFocus.focus();
      resolve(yes);
    };
    const cancel = () => close(false);
    signal?.addEventListener('abort', cancel, {once:true});
    const onKey = (ev) => { if (ev.key === 'Escape') { ev.stopPropagation(); close(false); } };
    back.addEventListener('click', (ev) => {
      if (ev.target === back) return close(false);
      const more = ev.target.closest('[data-more]');
      if (more) {
        const w = back.querySelector('.confirm-warning');
        const open = w.classList.toggle('is-clamped') === false;
        more.textContent = open ? 'Show less' : 'Read more';
        return;
      }
      const b = ev.target.closest('[data-confirm]');
      if (b) close(b.dataset.confirm === 'yes');
    });
    document.addEventListener('keydown', onKey, true);
    document.body.appendChild(back);
    back.querySelector('[data-confirm="no"]').focus();
  });
}
function settingsLine(k, val) { return `<div class="settings-row"><span class="settings-k">${escapeHtml(k)}</span><span class="settings-v">${escapeHtml(val)}</span></div>`; }
// ⛔ S-SANITIZE-DROPS (lane eco, 2026-12-03): every tag a template passed to `sanitizeHtml` writes must be here, or the element is
// REMOVED without a word. MEASURED (lap eco-lap2-btcexit, build 5daae00bd, 06:10): the minted swap card's `<textarea id="redeemTo">`
// was dropped, so a person who bought USDm with Bitcoin had no field to redeem it back ("the minted card shows the redeem field":
// exists false). `textarea` is as safe as `input`: its content is text to the parser (no element can hide in it) and its
// attributes pass the same `on*` / `javascript:` filter below. Census: `scratchpad/secure.py` census_sanitize_drops.
const SANITIZE_SAFE_TAGS = new Set(['div', 'span', 'b', 'i', 'em', 'strong', 'p', 'br', 'h1', 'h2', 'h3', 'h4', 'pre', 'code', 'button', 'a', 'img', 'small', 'ul', 'ol', 'li', 'table', 'thead', 'tbody', 'tr', 'td', 'th', 'label', 'input', 'textarea', 'select', 'option', 'section', 'header', 'footer', 'nav', 'hr', 'svg', 'path', 'circle', 'ellipse', 'rect', 'g', 'defs', 'lineargradient', 'radialgradient', 'stop', 'text', 'title', 'use', 'polygon', 'polyline', 'line', 'clippath', 'mask', 'filter', 'fegaussianblur', 'feoffset', 'feblend', 'femerge', 'femergenode']);
function sanitizeHtml(markup) {
  const doc = new DOMParser().parseFromString('<body>' + String(markup == null ? '' : markup) + '</body>', 'text/html');
  const walk = (node) => {
    for (const el of Array.from(node.children)) {
      if (!SANITIZE_SAFE_TAGS.has(el.tagName.toLowerCase())) { el.remove(); continue; }
      for (const a of Array.from(el.attributes)) {
        const n = a.name.toLowerCase(), v = String(a.value || '').trim().toLowerCase().replace(/\s+/g, '');
        const url = n === 'href' || n === 'src' || n === 'action' || n === 'xlink:href' || n === 'formaction';
        if (n.startsWith('on') || n === 'srcdoc' || (url && (v.startsWith('javascript:') || v.startsWith('vbscript:') || (v.startsWith('data:') && !v.startsWith('data:image/'))))) el.removeAttribute(a.name);
      }
      walk(el);
    }
  };
  walk(doc.body);
  return doc.body.innerHTML;
}

// What to CALL an asset the wallet holds. A tag is a 3-limb hex string, not a name — the registry that maps
// tags to symbols is the node's, so until a tag is registered the wallet shows a SHORT FINGERPRINT rather
// than inventing a ticker. Showing "asset 4f2a…" is honest about what is known; showing a guessed symbol
// beside someone's money is not, and a wrong ticker on a holding is how a user sends the wrong thing.
function assetLabel(tagHex) {
  if (tagHex === USDM_ASSET_TAG_HEX) return 'USDm';
  const known = (window.__ASSET_SYMBOLS || {})[tagHex];
  if (known) return known;
  // A token or NFT this wallet holds a VERIFIED card for (`rememberAssetCard`): its own symbol, with the start of its tag
  // beside it, because a symbol is not unique (anyone may create another "MOON") and the tag is what tells them apart.
  // ...or one the chain's own record names (`chainAssetRecord`, read from this wallet's own node).
  const card = assetCards()[String(tagHex).toLowerCase()] || _chainAssetRecords.get(String(tagHex).toLowerCase());
  return card ? card.symbol + ' (' + String(tagHex).slice(0, 6) + '…)' : ('asset ' + String(tagHex).slice(0, 6) + '…');
}
// ── ASSET CARDS: the names of created tokens and NFTs, kept on this device ───────────────────────────────────────────
// A card is the line an asset's creator shares. The wallet core recomputes the asset's tag from the card's own facts with
// the chain's derivation (`dapp_provider_asset_card`), so a name is kept ONLY under the tag it truly belongs to. No
// node is asked which asset this wallet looks at.
// LOCAL-STORAGE-REQUIRED: a card names an asset BEFORE the chain's own record of it can be read (its creation's block
//   has not settled on this wallet's node yet), and names one whose creation put no record there. Since spec §12.6 the
//   chain records every new asset's name and this wallet reads it from its OWN node (`chainAssetRecord`), so a card is
//   no longer the only way a name arrives; the cards a person was handed are still theirs to keep, so they stay here.
// bound: at most ASSET_CARDS_KEPT cards of at most 1,024 characters each (the core's own card limit), one key, about
//   0.3 MB at the very most; the oldest-used name is dropped past that. Names only, never funds or authority: a dropped
//   or lost name shows the asset by its tag until its card is added again.
const ASSET_CARDS_KEY = 'monerousd.assetCards';
const ASSET_CARDS_KEPT = 256;
let _assetCards = null;
// ⭐ WHAT THE CHAIN ITSELF RECORDED ABOUT AN ASSET (spec §12.6), by the tag its notes carry: its symbol, name, kind, id
// and collection, read from this wallet's OWN node (one keyed read of the node's own copy of the chain's directory;
// nothing is asked of anyone else). A record is written once and never changes, so one found is kept for this session;
// one not found yet is asked for again next time (a creation's record appears when its block has settled).
const _chainAssetRecords = new Map();
async function chainAssetRecord(tag) {
  const t = String(tag || '').toLowerCase();
  if (t.match(/^[0-9a-f]{48}$/) === null) return null; // a note tag is 24 bytes of hex; anything else is not asked
  if (_chainAssetRecords.has(t)) return _chainAssetRecords.get(t);
  try {
    const r = await nodeRpc('/dir/asset', { tag: t });
    if (r && r.found === true) {
      // a pool's share notes are named by the wallet's node from its pools (kind `share`: no id of its own, and `pool`
      // is the token whose pool they are a part of)
      // (a LOCKED share, spec §14, is a share too, with the Monday it unlocks on: `lock_unit` 0 is a plain share)
      const share = r.kind === 'pool_share' || r.kind === 'pool_share_locked';
      const rec = { symbol: String(r.symbol || ''), name: String(r.name || ''), kind: r.kind === 'nft' ? 'nft' : share ? 'share' : 'token', id: String(r.id || ''), collection: String(r.collection || ''), pool: String(r.pool_token || ''),
        lock_unit: share ? Math.max(0, Math.floor(Number(r.lock_unit) || 0)) : 0, unlock_secs: share ? Math.max(0, Math.floor(Number(r.unlock_secs) || 0)) : 0 };
      _chainAssetRecords.set(t, rec);
      return rec;
    }
  } catch (_) { /* the node did not answer: the asset stays unnamed for now */ }
  return null;
}

function assetCards() {
  if (_assetCards) return _assetCards;
  try { const v = JSON.parse(localStorage.getItem(ASSET_CARDS_KEY) || '{}'); _assetCards = (v && typeof v === 'object' && !Array.isArray(v)) ? v : {}; } catch (_) { _assetCards = {}; }
  return _assetCards;
}
async function rememberAssetCard(cardText) {
  const v = await _tauriInvoke('dapp_provider_asset_card', { card: String(cardText || '').trim() });
  const tag = String(v.tag_hex).toLowerCase();
  const all = assetCards();
  delete all[tag];                                   // re-added last: insertion order is the use order
  // A card that carries its asset's picture can be 100 KB, and this store keeps NAMES, so such a card is kept without
  // its picture; the app that showed the picture keeps it.
  // LOCAL-STORAGE-REQUIRED: the same store as declared above `ASSET_CARDS_KEY` (a created asset's name is in no proof,
  //   record or wire field a wallet can read back; it reaches a wallet only as a card a person hands it).
  // bound: at most ASSET_CARDS_KEPT entries, each a symbol, a name and a card of at most 1,024 characters (a longer
  //   card is not stored here): one key, about 0.3 MB at the very most, the oldest-used entry dropped past that.
  const full = String(v.card);
  all[tag] = { symbol: String(v.symbol), name: String(v.name), kind: v.kind === 'nft' ? 'nft' : 'token', card: full.length <= 1024 ? full : null, pictured: full.length > 1024 };
  const tags = Object.keys(all);
  for (let i = 0; i < tags.length - ASSET_CARDS_KEPT; i++) delete all[tags[i]];
  try { localStorage.setItem(ASSET_CARDS_KEY, JSON.stringify(all)); } catch (_) { /* private mode: named for this session */ }
  // the caller gets the whole verified card and its picture; only the names stay here
  return { tag, symbol: all[tag].symbol, name: all[tag].name, kind: all[tag].kind, card: full, art_hex: v.art_hex || null, art_mime: v.art_mime || null };
}
// An amount of an asset as a person reads it: an NFT is one whole thing, a token has 8 decimals.
function assetAmountText(tagHex, atomic) {
  const card = assetCards()[String(tagHex).toLowerCase()];
  if (card && card.kind === 'nft') return 'the NFT ' + card.symbol + ' "' + card.name + '"';
  return (Number(atomic) / 1e8).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' ' + assetLabel(tagHex);
}

// ── Real asset logos (inline SVG, clean-room from the ecosystem brand assets) ─────────────────────────────────
// The canonical MoneroUSD coin mark (metallic rim + the orange Monero-style M) and the assets the bridge swaps.
// Used for the wallet branding AND the unified swap activity row so a swap shows BOTH assets' real logos.
const LOGO_USDM = '<svg viewBox="0 0 256 256" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="uRimO" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#888"/><stop offset=".2" stop-color="#6a6a6a"/><stop offset=".5" stop-color="#555"/><stop offset=".8" stop-color="#444"/><stop offset="1" stop-color="#3a3a3a"/></linearGradient><linearGradient id="uRimI" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#707070"/><stop offset=".5" stop-color="#505050"/><stop offset="1" stop-color="#404040"/></linearGradient><radialGradient id="uFace" cx=".5" cy=".38" r=".55"><stop offset="0" stop-color="#4d4d4d"/><stop offset="1" stop-color="#2a2a2a"/></radialGradient><linearGradient id="uM" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f7941d"/><stop offset=".5" stop-color="#f5851a"/><stop offset="1" stop-color="#e07517"/></linearGradient></defs><circle cx="128" cy="128" r="122" fill="url(#uRimO)" stroke="#333" stroke-width="2"/><circle cx="128" cy="128" r="112" fill="url(#uRimI)"/><circle cx="128" cy="128" r="102" fill="url(#uFace)"/><circle cx="128" cy="128" r="102" fill="none" stroke="#3a3a3a" stroke-width="1.5"/><polygon points="62,178 62,88 128,154 194,88 194,178 176,178 176,118 128,166 80,118 80,178" fill="url(#uM)"/><rect x="42" y="162" width="38" height="16" rx="2" fill="url(#uM)"/><rect x="176" y="162" width="38" height="16" rx="2" fill="url(#uM)"/></svg>';
// Uniquify the coin's gradient ids per mount so multiple coins on one page never collide into a BLANK logo (the
// SVG-id duplicate-mount trap the front-end guard flags) — each injection gets its own id namespace.
let _logoSeq = 0;
function usdmCoinSvg() { const n = ++_logoSeq; return LOGO_USDM.replace(/(uRimO|uRimI|uFace|uM)\b/g, `$1${n}`); }
// Return a small logo chip for an asset symbol: each coin's OWN mark, read from the chain's own software.
// ⭐ ONE SOURCE (user 2026-11-10: "the real logos must be chain based ... the correct logo automatically anywhere on
// chain"): every node carries the native coins' marks and serves them at /api/token-logo/<SYM>; this wallet asks its
// own node (loopback, never a remote fetch), as it already did for SAT. `SOVEREIGN_BASE` is defined below; this runs at
// render time, after the script has loaded.
// ⛔ FOUND that day (audit lane): everything that was not BTC or SAT was drawn as the MoneroUSD coin, so a Monero swap
// showed MoneroUSD's logo beside "XMR". A symbol the chain has no mark for gets the chain's generated coin for that
// symbol, never another asset's logo.
function assetLogo(sym, tag) {
  const raw = String(sym || '').replace(/[^A-Za-z0-9]/g, '');
  const s = raw.toUpperCase().replace(/^W(?=BTC|XMR|ETH|ZEC|SOL)/, ''); // a wrapped name → its coin
  if (s === 'USDM') return `<span class="asset-logo">${usdmCoinSvg()}</span>`; // the wallet's own coin, drawn inline
  // an asset with no name yet: a plain chip that claims nothing (never MoneroUSD's coin beside something that is not USDm)
  if (s === '') return '<span class="asset-logo" style="display:grid;place-items:center;border-radius:50%;background:#2a2a33;color:#9aa0ad;font-weight:800">?</span>';
  // a created token is drawn with the picture the chain recorded for it, found by its own tag (a symbol is not unique); the
  // site host falls back to the generated coin when the chain holds none (user 2026-11-19)
  const t = /^[0-9a-f]{48}$/i.test(String(tag || '')) ? '?tag=' + String(tag).toLowerCase() : '';
  return `<span class="asset-logo"><img src="${SOVEREIGN_BASE}/api/token-logo/${s}${t}" alt="${s}" style="width:100%;height:100%;border-radius:50%;object-fit:cover" /></span>`;
}
// ⭐ SATOSHI — one read of everything the wallet shows about SAT: the asset's tag key (so `assetLabel` names the balance
// row), whether this node seals its mining rewards to THIS wallet (provisioned on the spot if not), how many rewards this
// wallet has located, and this validator's SAT custody weight. Cached for the renderers; refreshed by `loadGovernance`.
let _satStatus = null;
async function loadSatStatus() {
  const st = await walletCore('wallet_sat_status');
  if (st && st.sat_tag_hex) {
    window.__ASSET_SYMBOLS = Object.assign(window.__ASSET_SYMBOLS || {}, { [st.sat_tag_hex]: 'SAT' });
  }
  _satStatus = st;
  return st;
}
// Paint the real MoneroUSD mark into every branding mount ([data-usdm-logo]) — welcome, sidebar, debit card.
function paintLogos() {
  document.querySelectorAll('[data-usdm-logo]').forEach((el) => { el.innerHTML = sanitizeHtml(usdmCoinSvg()); });
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', paintLogos);
else paintLogos();

// Bridge to the node's PQ RPC. In Tauri → the Rust `node_rpc` command (in-process, private).
// In a plain browser (design preview) → direct fetch to the loopback node.
async function nodeRpc(path, body) {
  if (IN_TAURI) {
    return window.__TAURI__.core.invoke('node_rpc', { path, body: body ? JSON.stringify(body) : '' });
  }
  const res = await fetch(NODE_URL + path, {
    method: body ? 'POST' : 'GET',
    headers: body ? { 'content-type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  return res.json();
}

// Bridge to the Rust wallet core (PQ keygen / scan / WHIR-direct prove — all in-process). These
// commands exist only inside the desktop app; in a browser preview they are unavailable and the
// caller reports that unavailable state honestly, never a success it did not receive.
async function walletCore(cmd, args) {
  // Outside the wallet app (a browser preview) there is no wallet behind the page: say so in words, on any device.
  if (!IN_TAURI) throw Object.assign(new Error('Open the MoneroUSD app to do this.'), { notInApp: true });
  // Tauri v2 binds command args by their camelCase name; the app writes snake_case (amount_usdm, key_id, …).
  // Convert every key snake_case → camelCase here so ALL arg-taking commands (send/stake/bond/pay/…) bind.
  const a = args || {};
  const camel = {};
  for (const k in a) camel[k.replace(/_([a-z])/g, (_, c) => c.toUpperCase())] = a[k];
  return window.__TAURI__.core.invoke(cmd, camel);
}

// ⭐ MAINNET IS CLOSED UNTIL THE PUBLIC LAUNCH (user 2026-11-12: "i would like the wallet mainnet sellection greyed out so
// users cant start their own mainnet"). ONE flag, read by both network switchers below: the Mainnet buttons render
// disabled with the reason, a click on them changes nothing, and a choice stored before this release can never put
// the wallet on mainnet. The node a wallet starts already runs the wallet process's own network (testnet unless
// MONEROUSD_NET says otherwise); this keeps the screen from claiming a network the node is not on. Launch day flips
// it to true in the same release that ships the mainnet genesis.
const MAINNET_OPEN = false;
const NET_OPEN = (net) => net !== 'mainnet' || MAINNET_OPEN;
const state = {
  holdings: null,
  net: (() => {
    let stored = 'testnet';
    try { stored = localStorage.getItem('monerousd.net') || 'testnet'; } catch (_) { /* private mode: testnet */ }
    return NET_OPEN(stored) ? stored : 'testnet';
  })(),
  view: 'wallet',
};
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initCoinShelf); else initCoinShelf();
// Each Mainnet button says why it is greyed out, on the welcome toggle and in the top-bar menu alike.
for (const b of document.querySelectorAll('button[data-net]')) {
  if (NET_OPEN(b.dataset.net)) continue;
  b.disabled = true;
  b.setAttribute('aria-disabled', 'true');
  b.title = 'Mainnet starts at the public launch. This release runs the testnet, with test money only.';
  b.classList.remove('active');
}

function showScreen(id) {
  for (const s of document.querySelectorAll('[data-screen]')) s.classList.toggle('hidden', s.id !== id);
  // The deep-space backdrop persists across welcome/create/restore (full flythrough → sparkling starfield) and hides
  // once the wallet home opens — zero cost inside the app.
  if (typeof WelcomeSpace !== 'undefined') WelcomeSpace.sync(id);
}

// --- network toggle ---
// Before the mainnet launch the Mainnet tab says so instead of looking like a choice that silently does nothing (W12).
if (!MAINNET_OPEN) {
  const mb = document.querySelector('#netToggle button[data-net="mainnet"]');
  if (mb) { mb.disabled = true; mb.title = 'Mainnet opens at launch — this wallet runs on the public testnet'; mb.setAttribute('aria-disabled', 'true'); }
}
document.getElementById('netToggle').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-net]');
  if (!btn || btn.disabled || !NET_OPEN(btn.dataset.net)) return;
  state.net = btn.dataset.net;
  for (const b of document.querySelectorAll('#netToggle button')) b.classList.toggle('active', b === btn);
  probeNode();
});

// --- live node status (welcome screen): a LIVE MIRROR of the backend. One O(1) /get_info (sub-1s),
//     then a lightweight poll keeps re-reading so the on-screen block height climbs WITH the chain.
//     The wallet AUTO-manages its node (ensure_node reuses-or-starts exactly one), so a not-yet-reachable
//     node shows "Starting your node…" and the poll retries — the UI never shows a stale "no node". ---
let _statusPoll = null;
async function probeNode() {
  if (_statusPoll) { clearTimeout(_statusPoll); _statusPoll = null; }
  const el = document.getElementById('statusLine');
  const t0 = performance.now();
  try {
    const info = await nodeRpc('/get_info');
    const ms = Math.round(performance.now() - t0);
    if (info && (info.status === 'OK' || info.blocks != null)) {
      // MonerousD is a GHOSTDAG: the canonical chain HEIGHT is the selected tip's blue_score, NOT the count of
      // blocks materialized in the in-memory DAG (`blocks`, which is small after an O(1) #106 frontier-persist
      // restart — it never holds all history). Mirror blue_score so the footer shows the true chain height.
      const h = info.blue_score != null ? info.blue_score : (info.height != null ? info.height : (info.blocks ?? 0));
      // JOIN-MESH-OR-NOTHING mirror: mesh_joined=false means this node has not yet adopted/grafted from a
      // live peer, so its production is gated and the height will NOT climb. Render that state honestly
      // (amber "Joining mesh…") — a green "Connected" is reserved for a node actually on the mesh chain.
      if (info.mesh_joined === false) {
        el.innerHTML = `● Joining mesh… · block <b style="color:var(--text-1)">${Number(h).toLocaleString()}</b> · dialing peers · ${Number(ms)}ms`;
        el.style.color = 'var(--warn, #f5a623)';
        _statusPoll = setTimeout(probeNode, 2000);
        return;
      }
      el.innerHTML = `● Connected · block <b style="color:var(--text-1)">${Number(h).toLocaleString()}</b> · width ${Number(info.dag_width ?? 32)} · ${Number(ms)}ms`;
      el.style.color = 'var(--good)';
      _statusPoll = setTimeout(probeNode, 4000);
      return;
    }
    el.textContent = 'Node reachable, awaiting chain…';
    _statusPoll = setTimeout(probeNode, 2000);
  } catch (_) {
    el.innerHTML = 'Starting your node<span class="blink">…</span>';
    el.style.color = 'var(--text-3)';
    _statusPoll = setTimeout(probeNode, 1500);
  }
}

// --- create / restore navigation (screens are real DOM below) ---
// ADOPTABLE A1 (user 2026-10-24: "getting USDm takes three taps or fewer"): Create draws the seed at once — the words are on
// screen after ONE tap; "I've written it down" is the second; "Add money with Bitcoin" on home is the third.
// THE SAVED WALLET OPENS IN ONE TAP (lane speed5 2026-11-18, wallet audit W19/W20). Create and Restore save the phrase on
// this device; without this the app asked for the 24 words again at every launch. Create on a device that already holds
// a wallet replaces that saved wallet, so it now says so in plain words first (ADOPTABLE: nothing lost by surprise).
let _hasSavedWallet = false;
// ⭐ MANY SEEDS, ANY DEVICE (lane o1, 2026-12-02; AGENTS.md pillar 6, user that day: "users should be able to restore many different
// seeds on the same device or any different device as long as they have the seed with different balances just like you can on
// ethereum and btc"). Every wallet saved on this device opens in one tap; Create and Restore ADD a wallet (the core saves each under
// its own key id, `wallet_saved` lists them), so the old "a new one replaces it here" warning is gone because it is no longer true.
let _savedWallets = [];
function walletName(w) { return (w && w.label) ? w.label : 'Wallet ' + String((w && w.address_short) || '').slice(0, 10) + '…'; }
async function openSavedWallet(id, subEl) {
  if (state.openingWallet) return;
  const wasOpen = !!state.holdings;
  // Hide the previous wallet before the first wait, even if the next
  // wallet cannot supply a verified balance on its first read.
  resetWalletSessionState();
  const {signal} = _activitySession;
  state.openingWallet = true;
  if (subEl) subEl.textContent = 'Opening…';
  try {
    await walletCore('wallet_open_saved', id ? { id } : {});
    if (!signal.aborted) await openHome();
  } catch (e) {
    if (signal.aborted) return;
    if (wasOpen && await openNativeHoldings()) { renderBalance(); homeStatusPoll(); }
    if (!signal.aborted && subEl) subEl.textContent = 'Could not open: ' + String((e && e.message) || e);
  } finally {
    if (!signal.aborted) state.openingWallet = false;
  }
}
async function offerSavedWallets() {
  try {
    const r = await walletCore('wallet_saved');
    _savedWallets = (r && r.wallets) || [];
    _hasSavedWallet = !!(r && r.saved);
  } catch (_) { _savedWallets = []; _hasSavedWallet = false; }
  const open = document.getElementById('btnOpenSaved'), create = document.getElementById('btnCreate'), list = document.getElementById('savedWallets');
  if (!open || !create) return;
  const first = _savedWallets.find((w) => w.last) || _savedWallets[0];
  open.classList.toggle('hidden', !first);
  create.classList.toggle('demoted', !!first);
  if (first) {
    open.dataset.id = first.id;
    const label = open.querySelector('span');
    if (label && label.firstChild) label.firstChild.textContent = _savedWallets.length > 1 ? 'Open ' + walletName(first) : 'Open my wallet';
  }
  if (!list) return;
  const others = _savedWallets.filter((w) => !first || w.id !== first.id);
  list.innerHTML = '';
  for (const w of others) {
    const b = document.createElement('button');
    b.className = 'btn btn-ghost full saved-wallet'; b.type = 'button'; b.dataset.id = w.id; b.setAttribute('role', 'listitem');
    b.innerHTML = '<span>Open ' + escapeHtml(walletName(w)) + '<span class="sub">' + escapeHtml(String(w.address_short || '')) + '…</span></span>';
    b.onclick = () => openSavedWallet(w.id, b.querySelector('.sub'));
    list.appendChild(b);
  }
  list.classList.toggle('hidden', others.length === 0);
}
offerSavedWallets();
const _openSavedBtn = document.getElementById('btnOpenSaved');
if (_openSavedBtn) _openSavedBtn.addEventListener('click', () => openSavedWallet(_openSavedBtn.dataset.id || null, _openSavedBtn.querySelector('.sub')));
document.getElementById('btnCreate').addEventListener('click', async () => {
  showScreen('screen-create');
  const seed = document.getElementById('createSeed');
  const gen = document.getElementById('btnDoGenerate');
  if (gen && seed && seed.classList.contains('hidden')) gen.click();
});
document.getElementById('btnRestore').addEventListener('click', () => showScreen('screen-restore'));
for (const b of document.querySelectorAll('[data-back]')) b.addEventListener('click', () => showScreen('screen-welcome'));

/* ════════════════════════════════════════════════════════════════════════════════════════════════════════════
   WELCOME DEEP-SPACE FLYTHROUGH  ·  self-contained Canvas 2D (no WebGL, no dependencies — safe for the embedded,
   brotli-packed bundle). A distant orange sun anchors the vanishing point; scientifically-coloured planets
   (Mars, Earth, Jupiter, Saturn's rings, Neptune, Uranus) drift in from far away, spin, and sweep past the card
   single-file as the camera travels forward through a streaming starfield — "travelling through space, seeing the
   planets along the way." Deliberately restrained: only ~2 worlds in frame at once, black stays dominant, a scrim
   keeps the card crisp — impressive, never crowded. Runs ONLY while the welcome screen is visible; freezes to one
   static frame under prefers-reduced-motion; pauses when the tab is hidden. Design reference: the Explorer live
   DAG solar-system view (three.js), distilled here to a lean, dependency-free scene.
   ════════════════════════════════════════════════════════════════════════════════════════════════════════════ */
const WelcomeSpace = (() => {
  const TAU = Math.PI * 2;
  let canvas = null, scrim = null, ctx = null, raf = 0, running = false, initted = false, mode = 'full';
  let W = 0, H = 0, DPR = 1, tPrev = 0;
  let stars = [], flyers = [], order = [], orderI = 0;
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  // Phones render this decorative backdrop full-screen; at native 3× DPR + 60fps the per-frame planet-band fills
  // jank. On a coarse-pointer (touch) device we cap the backing-store DPR, throttle to ~30fps, and thin the star
  // field — same look, smooth on mobile (FAST pillar). Desktop keeps the full-fidelity 2× / 60fps path.
  const COARSE = (() => { try { return matchMedia('(pointer: coarse)').matches; } catch (_) { return /iPhone|iPad|iPod|Android/i.test(navigator.userAgent || ''); } })();

  // Scientifically-grounded palettes. R = relative radius (Jupiter the largest). Belts are fixed latitudes;
  // rotation is sold by drifting storms + the terminator, exactly as a real world reads at a glance.
  const BODIES = [
    { name:'Mars',    R:0.62, base:'#a7431e',
      bands:['#c1440e','#9a3416','#d0714a','#8f3013','#b8552b'], atmo:'rgba(232,142,92,0.12)', cap:'#e7d9c8' },
    { name:'Earth',   R:0.78, base:'#12406f', earth:true, atmo:'rgba(120,180,255,0.30)' },
    { name:'Jupiter', R:1.50, base:'#c6a877',
      bands:['#e6d6ac','#c49b6a','#a8794b','#dcc896','#b3794d','#cdb182'], spot:'#c25a3a', atmo:'rgba(224,184,132,0.13)' },
    { name:'Saturn',  R:1.18, base:'#d9c390',
      bands:['#e8d4a2','#ccb583','#ddc891','#c2aa76','#e0cd98'], ring:true, atmo:'rgba(232,212,160,0.12)' },
    { name:'Neptune', R:0.92, base:'#2c53c4',
      bands:['#3a63d6','#264aa6','#4b73e2','#2a3d8c','#3f68d8'], atmo:'rgba(122,152,255,0.24)' },
    { name:'Uranus',  R:0.86, base:'#8ed2d7',
      bands:['#a9dce1','#7ec5cc','#9bd3d8','#8bced3'], atmo:'rgba(162,222,227,0.20)' },
  ];

  function init() {
    canvas = document.getElementById('welcomeSpace');
    if (!canvas) return false;
    scrim = document.getElementById('spaceScrim');
    ctx = canvas.getContext('2d', { alpha: false });
    resize();
    addEventListener('resize', resize, { passive: true });
    // 2026-09-19 (the "cracked screen" on the iPhone welcome): WebKit on iOS composites a full-screen 2D canvas as
    // GPU tiles, and under memory pressure (the in-process node + Tor share the app's budget) it evicts and
    // re-rasterises tiles of the BACKING STORE at different times — a jagged seam with two scales of the same
    // scene on either side, static while the planets keep moving. The DOM above it is untouched. Two measures:
    // an INTEGER backing-store scale on phones (a fractional 1.5× is what the tiler re-samples across the seam),
    // and a self-heal that re-allocates the backing store (a fresh tile set) whenever the app returns to the
    // foreground and, on phones, every REALLOC_MS while the backdrop is live — cheap (one width assignment and
    // one repaint), never a visual jump (reallocation keeps the stars and flyers; only a real size change reseeds).
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) { pause(); return; }
      reallocate();
      if (running && !reduced.matches) play();
    });
    addEventListener('pageshow', () => { reallocate(); }, { passive: true });
    try { reduced.addEventListener('change', () => { seed(); running ? (reduced.matches ? (pause(), drawStatic()) : play()) : drawStatic(); }); } catch (_) {}
    initted = true;
    return true;
  }

  // A phone's backing store is an INTEGER 1× of its CSS size (a 1290×2796 display at 1× is ~14 MB of tiles, at the
  // former 1.5× ~32 MB — the tiler's seam appeared on the fractional scale); desktop keeps up to 2×.
  const REALLOC_MS = 20000;
  let reallocTimer = 0;
  function reallocate() {
    if (!canvas || !ctx) return;
    const w = Math.round(W * DPR), h = Math.round(H * DPR);
    canvas.width = w; canvas.height = h;           // assigning width DISCARDS the backing store: a fresh tile set
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    drawStatic();                                   // never leave it black between the discard and the next frame
  }
  function resize() {
    if (!canvas || !ctx) return;
    const dpr = COARSE ? 1 : Math.min(devicePixelRatio || 1, 2);
    const w = canvas.clientWidth || innerWidth, h = canvas.clientHeight || innerHeight;
    const changed = w !== W || h !== H || dpr !== DPR || stars.length === 0;
    DPR = dpr; W = w; H = h;
    canvas.width = Math.round(W * DPR); canvas.height = Math.round(H * DPR);
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    if (changed) seed();                             // a same-size event (iOS fires several at launch) keeps the scene
    // Setting canvas.width above CLEARS the backing store, so ALWAYS repaint a frame after a resize — otherwise a
    // resize that lands between the initial paint and the first RAF tick leaves the canvas black (the welcome
    // backdrop bug). When the animated loop is running its next frame repaints anyway; this is the safety net.
    drawStatic();
  }

  const vp = () => ({ x: W * 0.5, y: H * 0.40 });   // vanishing point = the distant sun

  function shuffle(a) { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; }

  function seed() {
    const n = Math.min(COARSE ? 95 : 320, Math.max(COARSE ? 55 : 130, Math.round(W * H / (COARSE ? 9000 : 6000))));
    stars = []; for (let i = 0; i < n; i++) stars.push(newStar(true));
    order = shuffle([...BODIES.keys()]); orderI = 0;
    flyers = [ newFlyer(2.7, 1), newFlyer(1.35, -1) ];
  }

  function newStar(anywhere) {
    const { x: vx, y: vy } = vp();
    let x, y;
    if (anywhere) { x = Math.random() * W; y = Math.random() * H; }
    else { const a = Math.random() * TAU, r = 6 + Math.random() * 34; x = vx + Math.cos(a) * r; y = vy + Math.sin(a) * r; }
    return { ang: Math.atan2(y - vy, x - vx), r: Math.max(4, Math.hypot(x - vx, y - vy)), x, y,
             z: 0.35 + Math.random() * 0.65,          // parallax depth
             s: 0.7 + Math.random() * 1.9,            // base size (px) — bigger + more pronounced
             tw: Math.random() * TAU,                 // twinkle phase
             tf: 0.5 + Math.random() * 2.6,           // OWN twinkle frequency → each star twinkles at its own rate
             tp: 1 + Math.random() * 3,               // twinkle sharpness → occasional bright sparkle, not a uniform pulse
             br: 0.55 + Math.random() * 0.45,         // peak brightness (some stars noticeably brighter)
             warm: Math.random() < 0.16 };            // a few warm-tinted stars for variety
  }

  function newFlyer(z, side) {
    const bi = order[orderI % order.length]; orderI++;
    return { bi, z, side, worldY: 0.10 + Math.random() * 0.15, rot: Math.random() * TAU, spin: 0.11 + Math.random() * 0.10 };
  }

  const FRAME_MS = COARSE ? 32 : 0;   // hold the decorative backdrop at ~30fps on phones (60fps there is wasteful jank)
  function frame(t) {
    if (!running) return;
    raf = requestAnimationFrame(frame);                        // keep the loop alive even on a skipped frame
    if (FRAME_MS && tPrev && (t - tPrev) < FRAME_MS) return;    // under the interval → skip step+render, hold the cap
    const dt = Math.min(0.05, tPrev ? (t - tPrev) / 1000 : 0.016); tPrev = t;
    step(dt); render(t / 1000);
  }

  function step(dt) {
    const { x: vx, y: vy } = vp();
    for (const s of stars) {
      s.r += (s.r * 0.14 + 5) * dt * s.z;                       // stream outward from the sun (parallax by depth)
      s.x = vx + Math.cos(s.ang) * s.r; s.y = vy + Math.sin(s.ang) * s.r;
      if (s.x < -24 || s.x > W + 24 || s.y < -24 || s.y > H + 24) Object.assign(s, newStar(false));
    }
    for (const f of flyers) {
      f.z -= dt * 0.38;                                          // camera flies forward
      f.rot += dt * f.spin;
      if (f.z < 0.40) Object.assign(f, newFlyer(3.4, -f.side));  // recycle far + alternate side → single-file
    }
    flyers.sort((a, b) => b.z - a.z);                            // painter's order: far first
  }

  function render(time) {
    const g = ctx.createLinearGradient(0, 0, 0, H);
    g.addColorStop(0, '#070610'); g.addColorStop(0.5, '#050409'); g.addColorStop(1, '#030205');
    ctx.fillStyle = g; ctx.fillRect(0, 0, W, H);
    // 'full' = the planet flythrough (Welcome). 'stars' = just the sparkling starfield (Create/Restore) with a calm,
    // faint sun for depth — no planets, so the seed forms stay uncluttered.
    drawSun(time, mode === 'full' ? 1 : 0.22);
    drawStars(time);
    if (mode === 'full') for (const f of flyers) drawFlyer(f);
    drawVignette();
  }

  function drawSun(time, intensity) {
    ctx.save(); ctx.globalAlpha = intensity;
    const { x: vx, y: vy } = vp();
    const R = Math.min(W, H) * 0.26 * (1 + Math.sin(time * 0.6) * 0.03);
    const gg = ctx.createRadialGradient(vx, vy, 0, vx, vy, R);
    gg.addColorStop(0, 'rgba(255,214,150,0.92)'); gg.addColorStop(0.12, 'rgba(255,150,40,0.52)');
    gg.addColorStop(0.42, 'rgba(255,106,0,0.15)'); gg.addColorStop(1, 'rgba(255,106,0,0)');
    ctx.fillStyle = gg; ctx.fillRect(0, 0, W, H);
    const core = ctx.createRadialGradient(vx, vy, 0, vx, vy, R * 0.13);
    core.addColorStop(0, 'rgba(255,242,218,1)'); core.addColorStop(1, 'rgba(255,190,110,0)');
    ctx.fillStyle = core; ctx.beginPath(); ctx.arc(vx, vy, R * 0.13, 0, TAU); ctx.fill();
    ctx.restore();
  }

  function drawStars(time) {
    ctx.save(); ctx.globalCompositeOperation = 'lighter';
    for (const s of stars) {
      // each star twinkles on its OWN frequency; the sharpness power turns it into a random sparkle (mostly calm,
      // occasional bright flash) rather than every star pulsing together.
      const tw = Math.pow(Math.abs(Math.sin(time * s.tf + s.tw)), s.tp);
      const a = Math.min(1, (0.18 + 0.82 * tw) * s.br);
      const rad = s.s * (0.7 + 0.5 * s.z);
      const col = s.warm ? '255,232,205' : '255,250,244';
      if (s.s > 1.5) {                                          // soft glow halo on the brighter stars → pronounced
        const g = ctx.createRadialGradient(s.x, s.y, 0, s.x, s.y, rad * 3.4);
        g.addColorStop(0, `rgba(${col},${(0.42 * a).toFixed(3)})`); g.addColorStop(1, `rgba(${col},0)`);
        ctx.globalAlpha = 1; ctx.fillStyle = g;
        ctx.beginPath(); ctx.arc(s.x, s.y, rad * 3.4, 0, TAU); ctx.fill();
      }
      ctx.globalAlpha = a; ctx.fillStyle = `rgb(${col})`;
      ctx.beginPath(); ctx.arc(s.x, s.y, rad, 0, TAU); ctx.fill();
    }
    ctx.restore(); ctx.globalAlpha = 1;
  }

  function proj(f) {   // perspective-project a flyer to screen: emerges near the sun, sweeps out to the side + down
    const { x: vx, y: vy } = vp();
    return {
      cx: vx + (f.side * 0.52 / f.z) * (W * 0.40),
      cy: vy + (f.worldY / f.z) * (H * 0.34),
      R:  (Math.min(W, H) * 0.11) * BODIES[f.bi].R / f.z,
    };
  }

  function drawFlyer(f) {
    const b = BODIES[f.bi];
    const { cx, cy, R } = proj(f);
    if (R < 1.2 || cx < -R * 3 || cx > W + R * 3 || cy - R > H) return;
    // Smooth entrance/exit: a world FADES IN as it emerges from the distant sun and FADES OUT as it drifts past the
    // camera — never a hard pop. (fade-in 3.40→2.85 · fully present 2.85→1.15 · fade-out 1.15→0.50, gone before it
    // recycles at z<0.40.) The whole body dissolves as ONE unit via a shared globalAlpha threaded through the draw.
    let alpha = 1;
    if (f.z > 2.85) alpha = (3.4 - f.z) / 0.55;
    else if (f.z < 1.15) alpha = (f.z - 0.5) / 0.65;
    alpha = Math.max(0, Math.min(1, alpha));
    if (alpha <= 0.02) return;
    ctx.globalAlpha = alpha;
    const { x: vx, y: vy } = vp();
    const lightA = Math.atan2(vy - cy, vx - cx);               // lit hemisphere faces the sun — a real terminator

    if (b.ring) drawRing(cx, cy, R, false);                    // Saturn's rings: back half (behind the disc)

    if (b.atmo) {                                              // atmosphere halo
      const ha = ctx.createRadialGradient(cx, cy, R * 0.92, cx, cy, R * 1.3);
      ha.addColorStop(0, b.atmo); ha.addColorStop(1, 'rgba(0,0,0,0)');
      ctx.fillStyle = ha; ctx.beginPath(); ctx.arc(cx, cy, R * 1.3, 0, TAU); ctx.fill();
    }

    ctx.save();
    ctx.beginPath(); ctx.arc(cx, cy, R, 0, TAU); ctx.clip();
    ctx.fillStyle = b.base; ctx.fillRect(cx - R, cy - R, 2 * R, 2 * R);
    if (b.earth) drawEarth(cx, cy, R, f.rot, alpha);
    else if (b.bands) drawBands(cx, cy, R, b.bands, f.rot, alpha);
    if (b.spot) {                                              // Jupiter's Great Red Spot, scrolling with rotation
      const ph = f.rot * 1.0;
      if (Math.cos(ph) > -0.05) { ctx.globalAlpha = 0.85 * alpha; ctx.fillStyle = b.spot;
        ctx.beginPath(); ctx.ellipse(cx + Math.sin(ph) * R * 0.9, cy + R * 0.22, R * 0.22, R * 0.12, 0, 0, TAU); ctx.fill(); ctx.globalAlpha = alpha; }
    }
    if (b.cap) { ctx.fillStyle = b.cap; ctx.globalAlpha = 0.7 * alpha;  // Mars polar cap
      ctx.beginPath(); ctx.ellipse(cx, cy - R * 0.82, R * 0.5, R * 0.2, 0, 0, TAU); ctx.fill(); ctx.globalAlpha = alpha; }
    // day → night terminator + limb darkening (radial shadow away from the sun)
    const lx = cx + Math.cos(lightA) * R * 0.7, ly = cy + Math.sin(lightA) * R * 0.7;
    const term = ctx.createRadialGradient(lx, ly, R * 0.2, cx, cy, R * 1.35);
    term.addColorStop(0, 'rgba(0,0,0,0)'); term.addColorStop(0.5, 'rgba(0,0,0,0)');
    term.addColorStop(0.86, 'rgba(0,0,0,0.55)'); term.addColorStop(1, 'rgba(0,0,0,0.92)');
    ctx.fillStyle = term; ctx.fillRect(cx - R, cy - R, 2 * R, 2 * R);
    const spec = ctx.createRadialGradient(lx, ly, 0, lx, ly, R * 0.9);  // soft sub-solar highlight
    spec.addColorStop(0, 'rgba(255,240,220,0.13)'); spec.addColorStop(1, 'rgba(255,240,220,0)');
    ctx.globalCompositeOperation = 'lighter'; ctx.fillStyle = spec; ctx.fillRect(cx - R, cy - R, 2 * R, 2 * R);
    ctx.restore();

    ctx.save();                                                // warm rim light on the sunlit edge
    ctx.globalCompositeOperation = 'lighter';
    let rimPx = R * 0.03; if (rimPx < 1) rimPx = 1; ctx.lineWidth = rimPx;
    ctx.strokeStyle = 'rgba(255,214,160,0.22)';
    ctx.beginPath(); ctx.arc(cx, cy, R * 0.99, lightA - 1.1, lightA + 1.1); ctx.stroke();
    ctx.restore();

    if (b.ring) drawRing(cx, cy, R, true);                     // rings: front half (over the disc)
    ctx.globalAlpha = 1;
  }

  function drawBands(cx, cy, R, cols, rot, alpha) {
    const N = cols.length;
    for (let i = 0; i < N; i++) { ctx.fillStyle = cols[i]; ctx.fillRect(cx - R, cy - R + i * (2 * R / N), 2 * R, 2 * R / N + 1); }
    for (let k = 0; k < 3; k++) {                              // drifting storms → the rotation cue
      const ph = rot + k * 2.1;
      if (Math.cos(ph) <= -0.05) continue;                     // hidden as it wraps to the far limb
      ctx.globalAlpha = (0.14 + 0.06 * Math.cos(ph)) * alpha;
      ctx.fillStyle = k % 2 ? 'rgba(255,255,255,0.7)' : 'rgba(60,40,25,0.5)';
      ctx.beginPath(); ctx.ellipse(cx + Math.sin(ph) * R * 0.9, cy + (k - 1) * R * 0.34, R * 0.17, R * 0.06, 0, 0, TAU); ctx.fill();
    }
    ctx.globalAlpha = alpha;
  }

  function drawEarth(cx, cy, R, rot, alpha) {
    ctx.fillStyle = '#2f7d4f';                                 // continents drifting with rotation
    for (let k = 0; k < 5; k++) {
      const ph = rot * 1.1 + k * 1.7;
      if (Math.cos(ph) <= -0.15) continue;
      ctx.globalAlpha = 0.9 * alpha;
      ctx.beginPath(); ctx.ellipse(cx + Math.sin(ph) * R * 0.75, cy + Math.cos(k * 2.1) * R * 0.5,
        R * (0.15 + 0.1 * Math.abs(Math.sin(k))), R * 0.12, k, 0, TAU); ctx.fill();
    }
    ctx.globalAlpha = 0.5 * alpha; ctx.fillStyle = '#eef4ff';  // cloud swirls
    for (let k = 0; k < 4; k++) {
      ctx.beginPath(); ctx.ellipse(cx + Math.sin(rot * 0.8 + k * 2.3) * R * 0.8, cy + (k - 1.5) * R * 0.4, R * 0.3, R * 0.08, 0.3, 0, TAU); ctx.fill();
    }
    ctx.globalAlpha = alpha;
  }

  function drawRing(cx, cy, R, front) {
    ctx.save(); ctx.translate(cx, cy); ctx.rotate(-0.42);      // tilt the ring plane
    const a0 = front ? 0 : Math.PI, a1 = front ? Math.PI : TAU, yr = 0.24;
    const bands = [                                            // radius ×R, thickness ×R, colour (Cassini gap = faint)
      [1.34, 0.14, 'rgba(232,214,168,0.42)'],
      [1.58, 0.26, 'rgba(224,206,160,0.60)'],
      [1.78, 0.06, 'rgba(150,132,96,0.12)'],
      [1.96, 0.24, 'rgba(214,194,150,0.48)'],
      [2.18, 0.16, 'rgba(188,168,124,0.28)'],
    ];
    for (const [rm, th, col] of bands) {
      ctx.strokeStyle = col;
      let bandPx = R * th; if (bandPx < 1) bandPx = 1; ctx.lineWidth = bandPx;
      ctx.beginPath(); ctx.ellipse(0, 0, R * rm, R * rm * yr, 0, a0, a1); ctx.stroke();
    }
    ctx.restore();
  }

  function drawVignette() {
    const g = ctx.createRadialGradient(W * 0.5, H * 0.5, Math.min(W, H) * 0.35, W * 0.5, H * 0.5, Math.max(W, H) * 0.72);
    g.addColorStop(0, 'rgba(0,0,0,0)'); g.addColorStop(1, 'rgba(2,2,6,0.55)');
    ctx.fillStyle = g; ctx.fillRect(0, 0, W, H);
  }

  function drawStatic() { if (ctx) { step(0); render(0); } }
  function play()  {
    if (raf) return; tPrev = 0; raf = requestAnimationFrame(frame);
    if (COARSE && !reallocTimer) reallocTimer = setInterval(() => { if (running && !document.hidden) reallocate(); }, REALLOC_MS);
  }
  function pause() {
    if (raf) cancelAnimationFrame(raf); raf = 0;
    if (reallocTimer) { clearInterval(reallocTimer); reallocTimer = 0; }
  }
  function start() {
    if (!initted && !init()) return;
    running = true;
    // The planets + stars MOVE on mobile exactly like the desktop wallet — the deep-space flythrough is the design.
    // Mobile stays smooth because the COARSE path is already tuned for a phone: the backing store is DPR-capped
    // (an integer 1×, not native 3×), the loop is throttled to ~30fps (FRAME_MS=32), and the star field is thinned — same
    // look, a fraction of the per-frame fill cost. Only `prefers-reduced-motion` (an explicit accessibility opt-out)
    // freezes to a single static frame. Production runs off the main thread (the node is on a Rust bg thread), so
    // the animation never competes with node/Tor bring-up.
    if (reduced.matches) { pause(); drawStatic(); return; }
    if (!document.hidden) play();
  }
  function stop() { running = false; pause(); }

  // Keep the space backdrop live across the onboarding screens: full planet flythrough on Welcome, the calm sparkling
  // starfield on Create + Restore. Hidden once the wallet home opens (display:none → zero cost inside the app).
  // The planets keep travelling behind the open wallet on a desktop (user 2026-11-18: "i actually like the planets continuing
  // their movement while the wallet is open"), dimmed under the app so every number stays readable. Phones keep the wallet
  // still: the measured WKWebView cost of a full-screen recomposite each frame (styles.css, Mobile PERF) stands there.
  const ONBOARDING = Object.assign({ 'screen-welcome': 'full', 'screen-create': 'stars', 'screen-restore': 'stars' },
    COARSE ? {} : { 'screen-home': 'full' });
  function sync(id) {
    if (!initted && !init()) return;
    const m = ONBOARDING[id];
    const show = m != null;
    if (canvas) { canvas.style.display = show ? 'block' : 'none'; canvas.classList.toggle('in-app', id === 'screen-home'); }
    if (scrim) { scrim.style.display = show ? 'block' : 'none'; scrim.classList.toggle('in-app', id === 'screen-home'); }
    if (!show) { stop(); return; }
    mode = m;
    start();
    drawStatic();   // repaint immediately so the mode switch (planets on Welcome → stars-only on Create/Restore) shows at once
  }

  return { start, stop, sync };
})();

// The welcome screen is the initial view — the backdrop starts here, PERSISTS on Create + Restore, and hides on home.
// DEFERRED to after first layout: at end-of-<body> script time the canvas may not yet have its CSS box, so a paint
// then lands in a 0-size / pre-composite backing store and is lost (the welcome backdrop showed pure black even on
// desktop). Paint on the next animation frame (layout flushed) AND again on `load`, so the planets + stars are up
// within the first frame on every device — no black flash, no missing backdrop.
const startSpace = () => WelcomeSpace.sync(
  ['screen-welcome', 'screen-create', 'screen-restore'].find(id => !document.getElementById(id)?.classList.contains('hidden')) || 'screen-home'
);
requestAnimationFrame(startSpace);
addEventListener('load', startSpace);

// --- restore: hand the seed to the Rust core, which derives the PQ keys + registers the scan key ---
const restoreBtn = document.getElementById('btnDoRestore');
if (restoreBtn) restoreBtn.addEventListener('click', async () => {
  const msg = document.getElementById('restoreMsg');
  const seed = (document.getElementById('restoreSeed').value || '').trim();
  if (!seed) { msg.textContent = 'Enter your 24 words or your master key.'; msg.style.color = 'var(--warn)'; return; }
  msg.textContent = 'Deriving PQ keys + scanning…'; msg.style.color = 'var(--text-2)';
  const t0 = performance.now();
  try {
    const r = await walletCore('wallet_restore', { seed });
    const ms = Math.round(performance.now() - t0);
    resetWalletSessionState(); // new identity ⇒ drop any prior wallet's in-memory swap-tracking before opening
    msg.innerHTML = `Restored in ${Number(ms)}ms — opening wallet…`; msg.style.color = 'var(--good)';
    console.log('[restore] wallet_restore ok in ' + ms + 'ms', r);
    openHome();
  } catch (e) {
    msg.textContent = (e && e.notInApp)
      ? 'Open the MoneroUSD app to restore a wallet.'
      : ('Restore failed: ' + (e && e.message || e));
    msg.style.color = 'var(--bad)';
  }
});

// COPY THE SEED (user 2026-11-18: "add a copy button to the seed so users can copy it easily"). Copies the 24 words, in
// order, exactly as drawn; the button then says where they belong. A webview that refuses the async clipboard API gets the
// classic selection copy, so the button never silently does nothing.
(function wireSeedCopy() {
  for (const id of ['btnCopySeed', 'btnCopyViewSeed']) {
  const b = document.getElementById(id); if (!b) continue;
  b.addEventListener('click', async () => {
    const text = b.dataset.seed || '';
    if (!text) return;
    let ok = false;
    try { await navigator.clipboard.writeText(text); ok = true; } catch (_) {
      try {
        const ta = document.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', '');
        ta.style.position = 'fixed'; ta.style.opacity = '0'; document.body.appendChild(ta); ta.select();
        ok = document.execCommand('copy'); ta.remove();
      } catch (_) { ok = false; }
    }
    b.textContent = ok ? 'Copied — paste it somewhere offline you trust, then copy something else over it'
                       : 'Copy is blocked here — select the words above and copy them';
  });
  }
})();

// ═══ THE CHAIN DECIDES, AND THE PERSON IS TOLD (wallet audit D8, lane speed5 2026-11-18) ═══════════════════════════════
// User 2026-11-18: "the wallet and the apps are missing a lot of pending/sent notifications that let the user know that their
// funds have been sent or moved, or are still unconfirmed. The chain should decide." Every action that moves value adds one
// line here: "waiting for the chain" until the chain's own answer turns it to done (or refused). Each check reads the
// wallet's own view of the chain (a send's spent input, a stake in Your stake, a new token in the balance, the change of a
// spent note back) — never a timer, never the screen's guess. There is no deadline: the line says it is still waiting.
const _tray = [];
function _trayBox() {
  let box = document.getElementById('pendingTray');
  if (!box) { box = document.createElement('div'); box.id = 'pendingTray'; box.className = 'pending-tray'; box.setAttribute('aria-live', 'polite'); document.body.appendChild(box); }
  return box;
}
function _trayDraw(it) {
  if (!it.el) { it.el = document.createElement('div'); it.el.className = 'pt-item'; _trayBox().appendChild(it.el); }
  const waitedS = Math.round((Date.now() - it.t0) / 1000);
  const word = it.state === 'landed' ? '✓ ' + it.done : it.state === 'refused' ? '✗ ' + (it.why || 'refused by the chain') : (waitedS > 180 ? 'still waiting for the chain' : 'waiting for the chain…');
  it.el.className = 'pt-item pt-' + it.state;
  it.el.textContent = it.label + ' — ' + (it.state === 'observed' ? it.done : word);
}
// trackPending(label, check, done): `check()` answers 'landed', 'refused' (or { refused: why }), or null for not yet.
function trackPending(label, check, done) {
  const session = _activitySession, net = state.net;
  const it = { label, check, done: done || 'done', state: 'pending', t0: Date.now(), el: null, why: '' };
  _tray.push(it); _trayDraw(it);
  const remove = () => {
    const index = _tray.indexOf(it);
    if (index >= 0) _tray.splice(index,1);
    it.el?.remove();
  };
  const current = () => session === _activitySession && net === state.net && !session.signal.aborted;
  const tick = async () => {
    if (!current()) return remove();
    let v = null;
    try { v = await it.check(); } catch (_) { v = null; }
    if (!current()) return remove();
    if (v === 'observed' || v?.observed) {
      if (v?.observed) it.done = v.observed;
      it.state = 'observed'; _trayDraw(it);
      setTimeout(remove, 9000);
      return;
    }
    if (v === 'landed') { it.state = 'landed'; _trayDraw(it); if (typeof renderBalance === 'function') renderBalance(); setTimeout(remove, 9000); return; }
    if (v === 'refused' || (v && v.refused)) { it.state = 'refused'; it.why = (v && v.refused) || ''; _trayDraw(it); setTimeout(remove, 20000); return; }
    _trayDraw(it);
    setTimeout(tick, 4000);
  };
  setTimeout(tick, 2500);
}
// Bound a single observation, never the payment. The next poll can read fresh
// state. Losing a reply does not resubmit the request or decide its outcome.
async function pendingWalletRead(read, signal, ms = 25000) {
  if (signal.aborted || ms <= 0) return null;
  let timer, cancel;
  const expired = new Promise(resolve => {
    cancel = () => resolve(null);
    signal.addEventListener('abort',cancel,{once:true});
    timer = setTimeout(cancel,Math.min(ms,25000));
  });
  try {
    return await Promise.race([read(),expired]);
  } finally {
    clearTimeout(timer);
    signal.removeEventListener('abort',cancel);
  }
}
// The chain-decided checks every action uses.
const chainCheck = {
  send: (nf, inputs, units) => {
    const session = _activitySession, net = state.net;
    const current = () => session === _activitySession && !session.signal.aborted && net === state.net;
    let pending;
    return async () => {
      if (!nf || !current()) return null;
      // Send and the tray observe one submission. Share only a read in flight.
      if (!pending) pending = pendingWalletRead(
        () => walletCore('wallet_send_status', { nullifier_hex: nf }),session.signal
      ).finally(() => { pending = null; });
      const s = await pending;
      if (!current() || !confirmedWalletRead(s) ||
          s.inputs !== inputs || s.sent_atomic !== String(units)) return null;
      if (s.conflicting === true) {
        if (inputs !== 1 || s.confirmed !== false || s.verdict !== false) return null;
        return { refused: 'This payment didn’t go through. Another payment spent the same funds.' };
      }
      if (Object.hasOwn(s, 'conflicting') && s.conflicting !== false) return null;
      return s.confirmed === true && s.verdict === true ? 'landed' : null;
    };
  },
  stakePosition: target => async () => (await _stakeTotalNow()) === target ? 'observed' : null,
  assetHeld: (tag) => async () => { const b = await walletCore('wallet_balance'); return tag && Number(((b && b.assets_atomic) || {})[String(tag).toLowerCase()] || 0) > 0 ? 'landed' : null; },
};
async function _stakeTotalNow() {
  const m = await walletCore('wallet_my_stake');
  // Pending notes are a subset of owned stake. A local total is never FINAL.
  if (!bondUnits(m?.staked_atomic)) throw Error('The wallet could not read your current stake.');
  return BigInt(m.staked_atomic);
}

// --- create: the Rust core draws a fresh CSPRNG PQ seed (never a fixed/derived-from-nothing key) ---
const genBtn = document.getElementById('btnDoGenerate');
if (genBtn) genBtn.addEventListener('click', async () => {
  const msg = document.getElementById('createMsg');
  const out = document.getElementById('createSeed');
  msg.textContent = 'Drawing a fresh post-quantum seed…'; msg.style.color = 'var(--text-2)';
  try {
    const r = await walletCore('wallet_generate');
    // Whole words in a numbered grid: a word is never split across a line (the old block broke "zebra" into "zeb / ra"),
    // so what a person writes down is exactly the seed, in order.
    const seedText = (r && r.seed) ? String(r.seed).trim() : '';
    const words = seedText.split(/\s+/).filter(Boolean);
    out.textContent = '';
    if (words.length > 1) {
      out.classList.add('seed-grid');
      words.forEach((w, i) => {
        const cell = document.createElement('span'); cell.className = 'seed-w';
        const n = document.createElement('i'); n.textContent = String(i + 1);
        cell.appendChild(n); cell.appendChild(document.createTextNode(w));
        out.appendChild(cell);
      });
    } else {
      out.classList.remove('seed-grid'); out.textContent = seedText;
    }
    out.classList.remove('hidden');
    const copyBtn = document.getElementById('btnCopySeed');
    if (copyBtn) { copyBtn.dataset.seed = seedText; copyBtn.textContent = 'Copy seed'; copyBtn.classList.remove('hidden'); }
    msg.textContent = 'Write this down and keep it offline. It is the only way to recover your funds.';
    msg.style.color = 'var(--warn)';
    document.getElementById('btnContinueCreate').classList.remove('hidden');
    genBtn.classList.add('hidden'); // one seed per create: drawing another would orphan the one on screen
  } catch (e) {
    msg.textContent = (e && e.notInApp)
      ? 'Open the MoneroUSD app to create a wallet.'
      : ('Create failed: ' + (e && e.message || e));
    msg.style.color = 'var(--bad)';
  }
});
const _btnContinue = document.getElementById('btnContinueCreate');
if (_btnContinue) _btnContinue.addEventListener('click', () => { const cb = document.getElementById('btnCopySeed'); if (cb) { cb.dataset.seed = ''; cb.classList.add('hidden'); } const sb = document.getElementById('createSeed'); if (sb) { sb.textContent = ''; sb.classList.add('hidden'); } resetWalletSessionState(); openHome(); });

// =========================================================================================
// HOME — desktop two-pane app. The sidebar nav switches ONE active view; each view LOADS real
// backend data on entry (balance/address/activity from the Rust core; validator set from the
// node). No hidden panels stacked off-screen — every nav click visibly swaps the content pane.
// =========================================================================================

// Render one activity row from a served PQ note (local ML-KEM decap — scan key never leaves).
function activityRowHtml(it) {
  const exact = validPaymentAmount(it.amount_atomic);
  let usdm = '—';
  if (exact || it.amount_atomic === '0') {
    usdm = cashBalanceText(it.amount_atomic);
  } else if (it.amount_atomic == null && Number.isFinite(it.usdm)) {
    usdm = it.usdm.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 8 });
  }
  const h = it.height;
  if (it.kind === 'coin_deposit' || it.kind === 'deposit_recovery') {
    const recovery = it.kind === 'deposit_recovery';
    const q = it.coin_quote;
    const quoted = q && q.asset === it.asset && validPaymentAmount(q.atomic) &&
      Number.isInteger(q.decimals) && q.decimals >= 0 && q.decimals <= 19;
    const amount = recovery ? 'refund unverified' :
      quoted ? atomicDecimal(q.atomic, q.decimals) + ' ' + it.asset : 'amount unavailable';
    const stage = recovery ? (it.swap_status === 'reclaimed' ? 'reclaim recorded' : 'reclaim requested') :
      it.swap_status === 'minted' ? 'mint recorded · delivery unverified' : 'delivery unverified';
    return `<div class="activity-row"><div class="activity-left"><span class="activity-kind k-swap">` +
      `${escapeHtml(it.asset)} ${recovery ? 'recovery' : 'deposit'}</span>` +
      `<span class="activity-meta">${escapeHtml(it.swap_id)} · ${stage}</span></div>` +
      `<span class="activity-amt swap pending">${escapeHtml(amount)}</span></div>`;
  }
  if (it.kind === 'coin_swap') {
    const route = (it.from_asset || 'Unknown') + ' → ' + (it.to_asset || 'Unknown');
    const credit = it.intermediate_final === true && validPaymentAmount(it.intermediate_atomic)
      ? 'Intermediate credit ' + potDecimal(it.intermediate_atomic) + ' USDm' : 'Intermediate credit unverified';
    return `<div class="activity-row"><div class="activity-left"><span class="activity-kind k-swap">Swap</span>` +
      `<span class="activity-meta">${escapeHtml(route)} · ${escapeHtml(credit)}</span></div>` +
      '<span class="activity-amt swap pending">Payout unverified</span></div>';
  }
  if (it.kind === 'swap') {
    // CHAIN-AWARE: swap history is scoped per-(seed,chain) on the backend (swaps_path_scoped), so every row here
    // belongs to THIS wallet on THIS chain — a cross-seed / cross-chain row can never reach the front end (no
    // "not on current chain" annotation, no struck-through leak). Status is a pure live mirror of the node.
    const st = it.swap_status || 'pending';
    const done = st === 'minted' && it.status === 'confirmed';
    const label = ({ awaiting_reserve: 'reserve forming', awaiting_deposit: 'awaiting deposit', deposit_detected: 'deposit seen',
      minting: 'minting', gathering_quorum: 'quorum signing', published: 'published · awaiting settlement',
      minted: done ? 'USDm credit final' : 'USDm credit unverified', redeemed: 'USDm burned · payout unverified' })[st] || st;
    const from = it.from_asset || it.asset || 'BTC';
    const to = it.to_asset || 'USDm';
    // ONE unified swap row: [fromLogo] FROM → [toLogo] TO with BOTH assets' real logos. The node suppresses the
    // settled note this swap produced, so a swap shows as a single exchange row — never a Buy row AND a duplicate
    // Received row (the double-count the user flagged). Neutral amount; the green +USDm belongs only to a real note.
    return `<div class="activity-row"><div class="activity-left">` +
           `<span class="activity-kind k-swap"><span class="swap-logos">${sanitizeHtml(assetLogo(from))}${sanitizeHtml(assetLogo(to))}</span>Swap</span>` +
           `<span class="activity-meta">${escapeHtml(it.swap_id)} · ${escapeHtml(from)} → ${escapeHtml(to)} · ${escapeHtml(label)}</span></div>` +
           `<span class="activity-amt swap${done ? '' : ' pending'}">${escapeHtml(usdm)} USDm</span></div>`;
  }
  // ⛔ IN-FLIGHT ACTIONS (actions.rs): a stake (and every action that registers) from the moment it is confirmed — its phase while
  // pending, "in a block" once it lands, and the plain reason when it stopped (nothing moved)
  if (it.kind === 'stake' || it.kind === 'unstake' || it.kind === 'claim') {
    const title = ({ stake: 'Stake', unstake: 'Unstake', claim: 'Reward claim' })[it.kind];
    const st = it.status;
    const meta = st === 'pending' ? (it.phase || 'pending') : st === 'failed' ? ('did not go through — ' + (it.why || 'nothing moved')) : 'in a block';
    return `<div class="activity-row"><div class="activity-left"><span class="activity-kind k-out">${escapeHtml(title)}</span>` +
           `<span class="activity-meta">${escapeHtml(meta)}</span></div>` +
           `<span class="activity-amt out${st === 'pending' ? ' pending' : ''}">${st === 'failed' ? '' : '−'}${escapeHtml(usdm)} USDm</span></div>`;
  }
  const out = it.direction === 'out';
  const staked = it.kind === 'staked';
  const kind = staked ? 'Staked' : (out ? 'Sent' : 'Received');
  const sign = out ? '−' : '+';
  // Token precision is not implied by a cash balance. Show exact atoms
  // for an unknown asset, and the indivisible item for a verified NFT.
  const tag = it.asset_tag_hex;
  let shown = usdm + ' ' + (it.unit || 'USDm');
  if (tag != null && it.unit !== 'SAT') {
    const card = assetCards()[tag];
    shown = !exact ? 'Amount unavailable' :
      card?.kind === 'nft' && it.amount_atomic === '1' ? assetAmountText(tag,1) :
      card?.kind === 'token' ? potDecimal(it.amount_atomic) + ' ' + assetLabel(tag) :
      it.amount_atomic + ' atomic units · ' + assetLabel(tag);
  }
  const pending = out ? it.status === 'pending' : !(exact && it.settled === true && it.status === 'confirmed');
  const dropped = it.status === 'dropped';
  // A known placement height alone cannot establish finality.
  const spent = !out && it.spent === true; // a received note that has since been spent on-chain (restart-proof)
  const feeLine = out && it.kind === 'sent' && it.status === 'confirmed' && validPaymentAmount(it.network_fee_atomic)
    ? ' · Network fee ' + usdAtomicText(it.network_fee_atomic) : '';
  const meta = out
    ? (staked ? 'into the stake pool' : ('to ' + (it.to || '—'))) + (dropped ? ' · input dropped · check the full payment with the recipient before resending' : pending ? ' · pending' : ' · sender input spent') + feeLine
    // A received note whose height is UNKNOWN must not be labelled with a block number it is not in.
    // The backend now sends `null` when the height is unknown (the node serves a RECORD ordinal under the
    // name "height", so storing it as a height would strand the wallet's cursor past the end of the chain).
    // Rendering that as `block 0` told the user the note was in the genesis block. MEASURED 2026-08-10 in the
    // real wallet after a live faucet drip: two `Received +1,000.00 USDm` rows both read `block 0`, and before
    // the backend fix they read `block 18,446,744,073,709,552,000`. The funds were correct both times; the
    // block was not. Say "on chain" when the position is not known, and only print a block when there is one.
    : ((Number.isSafeInteger(h) && h > 0 ? 'block ' + h.toLocaleString() + ' · ' : '') +
       (pending ? 'pending finality' : 'FINAL') + (spent ? ' · spent' : ''));
  return `<div class="activity-row"><div class="activity-left">` +
         `<span class="activity-kind ${out ? 'k-out' : 'k-in'}">${escapeHtml(kind)}</span>` +
         `<span class="activity-meta">${escapeHtml(meta)}</span></div>` +
         `<span class="activity-amt ${out ? 'out' : 'in'}${pending ? ' pending' : ''}${spent || dropped ? ' spent' : ''}">${dropped ? '' : escapeHtml(sign)}${escapeHtml(shown)}</span></div>`;
}

// ROWS UPDATE IN PLACE (wallet audit D3, lane speed5 2026-11-18; user: the lists "shouldnt flicker at every receive it should
// just tick up like a live counter"). MEASURED cause: every poll rebuilt the whole list's innerHTML, and every activity row
// carries an entry animation (styles.css rowIn), so every row replayed it on every refresh. Now a row whose markup is
// unchanged is left exactly where it is; a new row is inserted alone (and only it animates); a changed row is replaced alone.
function patchRows(box, htmlList) {
  if (!box) return;
  const want = htmlList.slice();
  const tpl = document.createElement('template');
  let cur = box.firstElementChild;
  for (const html of want) {
    if (cur && cur.dataset.rowHtml === html) { cur = cur.nextElementSibling; continue; }
    tpl.innerHTML = html.trim();
    const node = tpl.content.firstElementChild;
    if (!node) continue;
    node.dataset.rowHtml = html;
    // a row further down with the same markup moves up (an insert above it), every other is new
    let found = null;
    for (let n = cur; n; n = n.nextElementSibling) { if (n.dataset.rowHtml === html) { found = n; break; } }
    if (found) { box.insertBefore(found, cur); found.style.animation = 'none'; }
    else box.insertBefore(node, cur);
  }
  while (cur) { const next = cur.nextElementSibling; cur.remove(); cur = next; }
  for (const n of Array.from(box.children)) if (!n.dataset.rowHtml) n.remove(); // a placeholder ("Scanning…") goes once rows exist
}
function setRowsOrEmpty(box, htmlList, emptyHtml) {
  if (!box) return;
  if (htmlList.length) { delete box.dataset.emptyHtml; patchRows(box, htmlList); return; }
  if (box.dataset.emptyHtml !== emptyHtml) { box.innerHTML = emptyHtml; box.dataset.emptyHtml = emptyHtml; }
}

// The live balance — NO cache/store: every load RE-READS fresh (fetch-all served notes → local
// ML-KEM decap → sum owned). O(served notes), sub-1s.
let _balanceRead = 0, _balancePaint = 0, _paymentRevision = 0;
// Formatting a whole USDm Number can merge adjacent atomic balances. Give
// Intl the decimal string directly, including for change still in flight.
const cashBalanceFormat = new Intl.NumberFormat(undefined, {minimumFractionDigits:2, maximumFractionDigits:8});
function cashBalanceText(units) { return cashBalanceFormat.format(potDecimal(units)); }
function verifiedHomeRead(b) {
  if (!confirmedWalletRead(b) || b.balance_verified !== true || b.verdict !== 'verified') return false;
  const amounts = [b.atomic, b.final_atomic, b.settling_atomic, b.pending_atomic, b.confirming_atomic, b.pending_change_atomic];
  return amounts.every(n => Number.isSafeInteger(n) && n >= 0) &&
    b.atomic - b.settling_atomic === b.final_atomic && b.confirming_atomic <= b.pending_atomic &&
    b.usdm === b.atomic / 1e8 && b.settling_usdm === b.settling_atomic / 1e8 &&
    b.pending_usdm === b.pending_atomic / 1e8 && b.pending_change_usdm === b.pending_change_atomic / 1e8;
}
// Combine only background notifications that arrive together. A payment
// review or manual refresh always starts its own fresh balance read.
function renderBalanceLater() {
  const session = state.holdings;
  if (!holdingCurrent(session) || session.balanceTimer != null) return;
  session.balanceTimer = setTimeout(() => {
    session.balanceTimer = null;
    if (holdingCurrent(session)) renderBalance();
  }, 50);
}
// Every non-USDm asset this wallet holds, one row each, into the home card "Your assets". Returns how many.
// Amounts come in atomic units (`assets_atomic`): an NFT is ONE unit and reads "the only one", never 0.00000001.
// A name comes from the asset's verified card when this wallet has one, else its tag's first characters; the logo is
// the chain's own (`assetLogo`: the node's mark for a coin, its generated coin for any other symbol).
function renderHeldAssets(b) {
  const card = document.getElementById('heldAssetsCard');
  const box = document.getElementById('heldAssets');
  if (!card || !box) return 0;
  const atomic = (b && b.assets_atomic) || {};
  // a stake position ([STKE, epoch, REWD]: limbs 0 and 2 read 454b5453… and 44574552… little-endian) is shown under Earn (D2)
  const isStakePos = (t) => String(t).toLowerCase().startsWith('454b5453') && String(t).toLowerCase().slice(32, 40) === '44574552';
  const held = Object.keys(atomic).filter((tag) => tag !== USDM_ASSET_TAG_HEX && Number(atomic[tag]) > 0 && !isStakePos(tag));
  // ⭐⭐ NW1-KIND-e: a bridge coin is held as an ORDER LEAF (`bridge_coins_atomic`), never a payment: shown here as the coin in the
  // bridge (being swapped, or on its way back to the person's own coin address), and never offered by the Send picker
  const bridge = (b && b.bridge_coins_atomic) || {};
  const inBridge = Object.keys(bridge).filter((tag) => Number(bridge[tag]) > 0);
  card.hidden = held.length === 0 && inBridge.length === 0;
  // TOTAL-USD: each held asset's row dollars go to the total; an asset no longer held leaves it (an NFT has no dollar figure: not counted)
  for (const k of [..._totalParts.keys()]) if (k.startsWith('a:') && !held.includes(k.slice(2))) _totalParts.delete(k);
  for (const k of [..._totalParts.keys()]) if (k.startsWith('b:') && !inBridge.includes(k.slice(2))) _totalParts.delete(k);
  const bridgeRows = inBridge.map((tag) => {
    const coin = (window.__ASSET_SYMBOLS || {})[tag] || 'coin';
    const units = Number(bridge[tag]) / 1e8;
    const px = heldUsdPer(coin);
    setTotalPart('b:' + tag, px != null ? units * px : null, true);
    const usdLine = px != null ? '<span class="held-asset-usd">' + escapeHtml(usdText(units * px)) + '</span>' : '';
    return '<div class="held-asset">' + sanitizeHtml(assetLogo(coin, '')) +
      '<div class="held-asset-name"><b>' + escapeHtml(coin) + '</b><span>in the bridge: being swapped, or on its way to your own ' + escapeHtml(coin) + ' address</span></div>' +
      '<div class="held-asset-amt">' + escapeHtml(units.toLocaleString(undefined, { maximumFractionDigits: 8 })) + usdLine + '</div></div>';
  });
  const cards = assetCards();
  patchRows(box, held.map((tag) => {
    const coin = (window.__ASSET_SYMBOLS || {})[tag];            // SAT and any other coin the core names
    // named by a card this wallet was handed, else by the chain's own record of the asset (read from this wallet's
    // own node; when it arrives the list is drawn again)
    const c = cards[String(tag).toLowerCase()] || _chainAssetRecords.get(String(tag).toLowerCase());
    if (!coin && !c) chainAssetRecord(tag).then((r) => { if (r) renderBalanceLater(); });
    const nft = c && c.kind === 'nft';
    const title = coin || (c ? c.symbol : 'asset ' + String(tag).slice(0, 6) + '…');
    const under = coin ? '' : c ? c.name + ' · ' + String(tag).slice(0, 6) + '…' : 'reading its name from the chain';
    const amount = nft ? (Number(atomic[tag]) >= 1 ? 'the only one' : '') : (Number(atomic[tag]) / 1e8).toLocaleString(undefined, { maximumFractionDigits: 8 });
    // UI-USD (user 2026-11-28: "the sat balance and all of our supported assets should show the live usd value"): the dollars beside
    // each priced holding, from the chain's own marks (a coin) or the SAT/BTC pool's last clearing price times Bitcoin's mark (SAT)
    const px = !nft && coin ? heldUsdPer(coin) : null;
    const usdLine = px != null ? '<span class="held-asset-usd">' + escapeHtml(usdText(Number(atomic[tag]) / 1e8 * px)) + '</span>' : '';
    if (!nft) setTotalPart('a:' + tag, px != null ? Number(atomic[tag]) / 1e8 * px : null, true);
    // UI-SATTICK: the SAT row carries the live total of this wallet's mining rewards (one line, never a row a block); its number
    // is written by `tickSatRewards`, so the row's markup stays the same while it ticks
    const tick = coin === 'SAT' ? '<span class="sat-rewards-tick" id="satRewardsTick" hidden></span>' : '';
    return '<div class="held-asset">' + sanitizeHtml(assetLogo(coin || (c && c.symbol) || '?', coin ? '' : tag)) +
      '<div class="held-asset-name"><b>' + escapeHtml(title) + (nft ? ' <span class="held-asset-kind">NFT</span>' : '') + '</b><span>' + escapeHtml(under) + '</span>' + tick + '</div>' +
      '<div class="held-asset-amt">' + escapeHtml(amount) + usdLine + '</div></div>';
  }).concat(bridgeRows));
  tickSatRewards();
  if (held.some((tag) => (window.__ASSET_SYMBOLS || {})[tag] === 'SAT')) refreshSatRewards();
  return held.length + inBridge.length;
}
// ⭐ ANY-AMOUNT (2026-12-02; user that day: "Our tokens, sat, nfts etc should be able to be sent easily"): the Send screen's picker offers
// USDm, SAT and EVERY other asset this wallet holds (each token by its name, each NFT marked), drawn from the same balance read as the
// "Your assets" list, so what can be sent is what is held. A token is sent by `wallet_send_asset` (any amount up to all of it). The
// choice the person made stays chosen while it is still held.
function syncSendAssets(b) {
  const sel = document.getElementById('sendAsset');
  if (!sel) return;
  const atomic = (b && b.assets_atomic) || {};
  const sat = satTagHex();
  const isStakePos = (t) => String(t).toLowerCase().startsWith('454b5453') && String(t).toLowerCase().slice(32, 40) === '44574552';
  const cards = assetCards();
  const tokens = Object.keys(atomic).filter((t) => t !== USDM_ASSET_TAG_HEX && t !== sat && Number(atomic[t]) > 0 && !isStakePos(t));
  // A directory response can arrive after the balance. The same tag can
  // acquire its name and NFT unit while a confirmation is already open.
  const want = [{ value: 'USDM', label: 'USDm' }, { value: 'SAT', label: 'SAT · Satoshi' }];
  for (const t of tokens) {
    const c = cards[String(t).toLowerCase()] || _chainAssetRecords.get(String(t).toLowerCase());
    const sym = (window.__ASSET_SYMBOLS || {})[t] || (c ? c.symbol : 'asset ' + String(t).slice(0, 6) + '…');
    const nft = c?.kind === 'nft';
    want.push({ value: 'tag:' + t, symbol: sym, nft, label: sym + (nft ? ' · NFT' : c?.name ? ' · ' + c.name : '') });
  }
  const matches = (o, item) => !!o && !!item && o.value === item.value && o.textContent === item.label &&
    o.dataset.symbol === item.symbol && !!o.dataset.nft === !!item.nft;
  if (sel.options.length === want.length && want.every((item, i) => matches(sel.options[i], item))) return;
  const selected = want.find(item => item.value === sel.value);
  const changed = !matches(sel.selectedOptions[0], selected);
  sel.replaceChildren(...want.map(item => {
    const option = new Option(item.label, item.value);
    if (item.symbol !== undefined) option.dataset.symbol = item.symbol;
    if (item.nft) option.dataset.nft = '1';
    return option;
  }));
  sel.value = selected?.value || 'USDM';
  if (changed) sel.dispatchEvent(new Event('change'));
}
// UI-USD: one dollar price a held coin, read at most every 30 s; a price that arrives draws the list again. A coin with no price
// on this chain shows no dollar line (never a guess).
const _heldPx = new Map();
function heldUsdPer(coin) {
  const e = _heldPx.get(coin);
  if (!e || Date.now() - e.at > 30000) {
    if (!e || !e.busy) {
      _heldPx.set(coin, Object.assign(e || { usd: null }, { busy: true, at: (e && e.at) || 0 }));
      (coin === 'SAT' ? earnSatUsdMarket() : assetUsdPrice(coin)).then((u) => {
        const was = (_heldPx.get(coin) || {}).usd;
        _heldPx.set(coin, { usd: u, at: Date.now(), busy: false });
        if (u !== was) renderBalanceLater();
      }).catch(() => { _heldPx.set(coin, { usd: was0(coin), at: Date.now(), busy: false }); });
    }
  }
  return (_heldPx.get(coin) || {}).usd ?? null;
}
function was0(coin) { return (_heldPx.get(coin) || {}).usd ?? null; }
// UI-SATTICK: the rewards total comes with every activity read (`wallet_activity` sums the reward notes the wallet's own sweep
// located); on the home screen it is read at most every 15 s while SAT is held. The figure counts up to each new total.
state.satRewards = state.satRewards || { total: 0, shown: 0, at: 0, busy: false };
function noteSatRewards(r) {
  if (r && typeof r.sat_rewards === 'number') { state.satRewards.total = r.sat_rewards; state.satRewards.n = Number(r.sat_rewards_n || 0); tickSatRewards(); }
}
function refreshSatRewards() {
  const sr = state.satRewards;
  if (sr.busy || Date.now() - sr.at < 15000) return;
  sr.busy = true;
  walletCore('wallet_activity').then(r => { if (sr === state.satRewards) noteSatRewards(r); }).catch(() => {}).finally(() => { sr.busy = false; sr.at = Date.now(); });
}
let _tickRaf = 0;
function tickSatRewards() {
  const el = document.getElementById('satRewardsTick');
  const sr = state.satRewards;
  if (!el) return;
  if (!(sr.total > 0)) { el.hidden = true; return; }
  el.hidden = false;
  const draw = (v) => {
    const usd = heldUsdPer('SAT');
    el.textContent = '▲ ' + v.toLocaleString(undefined, { minimumFractionDigits: 4, maximumFractionDigits: 8 }) + ' SAT rewards' + (usd != null ? ' · ' + usdText(v * usd) : '');
  };
  if (sr.shown >= sr.total || !sr.shown) { sr.shown = sr.total; draw(sr.total); return; }
  cancelAnimationFrame(_tickRaf);
  const from = sr.shown, to = sr.total, t0 = performance.now(), dur = 1200;
  el.classList.add('ticking');
  const step = (now) => {
    const k = Math.min(1, (now - t0) / dur), v = from + (to - from) * (1 - Math.pow(1 - k, 3));
    sr.shown = v; draw(v);
    if (k < 1) _tickRaf = requestAnimationFrame(step); else { sr.shown = to; el.classList.remove('ticking'); }
  };
  _tickRaf = requestAnimationFrame(step);
}
// ⭐⭐ NATIVE HOLDINGS H1 (AGENTS.md §1 TRUE NORTH STAR, user 2026-11-28: "deposit btc and hold it non custodially … The held assets
// must show up in the wallet with their exact correct logos and prices and be spendable"): the Bitcoin under this wallet's own vault
// keys, read through its own node (`wallet_btc_holding`) at most every 20 s (a read walks the vault's addresses), shown with the
// Bitcoin logo, its amount and its dollars; Receive shows an address of the person's own and its QR, Send pays on Bitcoin.
// ⛔ COIN-RECEIVE-RACE (lane o1, 2026-12-01): the same rule as `coinHolding` — a render in flight is awaited, never skipped, so Receive
// tapped while the first render waits on the wallet core shows the address it brings (pin ui-pins/coin_receive_race.test.mjs).
function renderBtcHolding(force) {
  const amt = document.getElementById('btcHoldingAmt');
  if (!amt) return Promise.resolve(state.btcHolding);
  return readHolding('btcHolding', force, 20000, session => renderBtcHoldingNow(amt, session));
}
async function renderBtcHoldingNow(amt, session) {
  const sub = document.getElementById('btcHoldingSub'), usd = document.getElementById('btcHoldingUsd');
  try {
    // PRICE-INSTANT: the remembered amount and price paint before Bitcoin answers (`paintHolding`)
    const h = await paintHolding({ id: 'btc', ticker: 'BTC', key: 'btc', digits: 8, amtEl: amt, usdEl: usd,
      scanPending: state.btcHolding === null,
      known: state.btcHolding ? Number(state.btcHolding.btc || 0) : null }, () => walletCore('wallet_btc_holding'));
    if (!holdingCurrent(session)) return null;
    state.btcHolding = h;
    sub.textContent = Number(h.arriving_sats) > 0
      ? (Number(h.arriving_sats) / 1e8).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' BTC arriving — spendable at its first Bitcoin confirmation'
      : (Number(h.sats) > 0 ? 'On Bitcoin, held by the keys of your 24 words' : 'Hold Bitcoin under your own keys — nothing to pay to hold it');
  } catch (e) {
    // Receive retries by itself. Never reuse the previous scan's address
    // or present its inputs as spendable while this scan is incomplete.
    if (!holdingCurrent(session)) return null;
    state.btcHolding = null;
    amt.textContent = '— BTC';
    usd.textContent = 'Checking Bitcoin balance…';
    if (typeof setTotalPart === 'function') setTotalPart('btc', null, true);
    sub.textContent = 'Your node could not read Bitcoin right now: ' + String((e && e.message) || e).slice(0, 140);
  }
  return state.btcHolding;
}
// ⛔ RECEIVE-WAITS-BY-ITSELF (lane eco, 2026-12-07; pillar 9 NOTHING MANUAL). One tap on Receive ends showing the person's own
// address, however long the coin's own wallet takes to answer. Before, every coin's Receive read its holding ONCE and, with no
// address yet, said "try ↻ Refresh" and never asked again: a step the person had to take. MEASURED: lap14_a ui-live-native-swaps
// (1d81063e0, 2026-12-07 10:51) "Receive XMR shows the person's own address" FAILED with no address in 180 s while the wallet core
// started Monero's own wallet program (it waits ≤ 60 s for it, holdings.rs `xmr_wallet`). Pin: ui-pins/receive_waits.test.mjs (red
// on the page before this, green after).
// The rule, one site for every coin (Bitcoin, Monero, and every `coinHolding` row):
// - while no address is known the panel says what it waits on, in the wallet core's own words, and asks again RECEIVE_RETRY_MS after
//   each answer (one read in flight at a time; a read that itself waits, as Monero's ≤ 60 s start does, is never stacked on);
// - it ends the moment the holding names an address (the address and its QR show), or the moment the panel is no longer its own:
//   the person tapped Send or Receive again (a second tap takes over; the first loop stops), or the panel left the page.
// Cost: one holding read per RECEIVE_RETRY_MS while a Receive panel waits on screen; nothing once it shows an address or is left.
// Hides: nothing new leaves the device (the same local wallet-core read the tap already made).
const RECEIVE_RETRY_MS = 5000;
let _receiveWaits = 0;
async function receiveWhenReady(panel, render, head, detail, show) {
  if (!panel) return;
  const id = 'rw' + (++_receiveWaits);
  let asked = 0;
  const line = () => '<div class="settings-empty" data-receive-wait="' + id + '">' +
    escapeHtml(asked ? head + ' — ' + detail() + ' · asking again by itself' : head + '…') + '</div>';
  const ours = () => panel.isConnected !== false && panel.innerHTML.includes('data-receive-wait="' + id + '"');
  panel.innerHTML = line();
  for (;;) {
    const h = await render(true);
    asked++;
    if (!ours()) return;
    if (h && h.receive_address) { show(h); return; }
    panel.innerHTML = line();
    await new Promise((r) => setTimeout(r, RECEIVE_RETRY_MS));
    if (!ours()) return;
  }
}
async function btcReceive() {
  const panel = document.getElementById('btcHoldingPanel');
  await receiveWhenReady(panel, renderBtcHolding, 'Getting your Bitcoin address', () => document.getElementById('btcHoldingSub').textContent, (h) => {
    panel.innerHTML = depositBlockHtml('Send Bitcoin (' + escapeHtml(String(h.network || '')) + ') to your own address', h.receive_address,
      'It stays yours, on Bitcoin, under the keys of your 24 words. Holding it costs nothing; it shows here at its first confirmation.');
    fillDepositBlock(panel, 'BTC', h.receive_address);
  });
}
function btcSendForm() {
  const panel = document.getElementById('btcHoldingPanel');
  const h = state.btcHolding || {};
  // the Send page's own layout (field label, the address box, the amount, one primary button, the status line)
  panel.innerHTML = '<div class="field-label">Pay to</div>' +
    '<textarea class="addr-input" id="btcSendTo" rows="2" spellcheck="false" placeholder="A Bitcoin address"></textarea>' +
    '<div class="field-label">Amount</div>' + amountBox({ id: 'btcSendAmt', ticker: 'BTC', purpose: 'send', placeholder: '0.00000000' }) +
    '<button class="btn btn-primary full" id="btcSendGo">Send BTC</button><div class="send-status" id="btcSendStatus"></div>';
  document.getElementById('btcSendGo').onclick = btcSendGo;
}
// ⭐⭐ S1 — SWAP the Bitcoin this wallet holds over the bridge, paid from the person's own keys: to USDm (the private deposit) or to
// SAT (the SAT market's deposit order). One segmented choice, one amount, and every cost in dollars before anything moves.
const COIN_LOGO = { USDm: 'assets/coins/USDm.svg', SAT: 'assets/coins/SAT.png', BTC: 'assets/coins/BTC.svg', XMR: 'assets/coins/XMR.svg', ETH: 'assets/coins/ETH.svg', SOL: 'assets/coins/SOL.svg', ZEC: 'assets/coins/ZEC.svg' };
// ⭐⭐ ANY-TO-ANY (2026-12-02): every held coin swaps to every other through the SAT pools, paid to the person's own holding of it
// (holdings.rs `own_payout`). One "you receive" line for every two-leg swap, from the core's `receive_coin` / `receive_ticker`.
const COIN_INFO = { BTC: ['Bitcoin', 8], XMR: ['Monero', 12], ETH: ['Ether', 8], SOL: ['SOL', 9], ZEC: ['Zcash', 8] };
function receivedText(q) {
  const t = q.receive_ticker || q.to, info = COIN_INFO[t] || [t, 8];
  const n = q.receive_coin != null ? q.receive_coin : q['receive_' + String(t).toLowerCase()];
  return '≈ ' + Number(n || 0).toLocaleString(undefined, { maximumFractionDigits: info[1] }) + ' ' + t + ' in your own ' + info[0] + ', through the SAT pools (two batches)';
}
// Hold one action from the quote through the reply. An interruption after approval can
// leave a transfer on the foreign chain. Never replay that action on a second tap.
function bindSwapAction(id, submit) {
  const button = document.getElementById(id);
  button.onclick = async () => {
    if (button.disabled) return;
    button.disabled = true;
    try { await submit(); } finally { button.disabled = false; }
  };
}

function matchesPieceQuote(quote, amount, deposit, kept, fee, digits) {
  const unit = 10 ** digits;
  const atomic = x => Math.round(x * unit);
  return Number.isFinite(amount) && amount > 0 && Number.isSafeInteger(atomic(amount))
    && Number.isFinite(deposit) && deposit > 0 && Number.isFinite(kept) && kept >= 0
    && Number.isFinite(fee) && fee >= 0 && Array.isArray(quote.pieces) && quote.pieces.length > 0
    && quote.pieces.length === quote.pieces_n
    && quote.pieces.every(x => Number.isFinite(x) && x > 0 && atomic(x) > 0)
    && quote.pieces.reduce((sum, x) => sum + atomic(x), 0) === atomic(deposit)
    && Math.abs(deposit + kept - amount) <= 0.5 / unit + Number.EPSILON * amount;
}
function receiptId(x) { return typeof x === 'string' && x.length > 0 && x === x.trim(); }
function publishedPieces(r, quote) {
  return r?.verdict === 'PUBLISHED' && Array.isArray(r.pieces) && r.pieces.length === quote.pieces_n
    && r.pieces.every((p, i) => p?.piece === quote.pieces[i] && receiptId(p.txid) && receiptId(p.swap_id))
    && new Set(r.pieces.map(p => p.txid)).size === quote.pieces_n
    && new Set(r.pieces.map(p => p.swap_id)).size === quote.pieces_n;
}
// A pieced quote names one piece's network fee in the chain's units (`piece_fee_atomic`, and whether it is a maximum): the figure the
// confirmation shows, which the submission carries and which bounds every piece (Codex review of 786501c2b).
// TWO-PARTY-REVIEWED: the other side is the core's quote (holdings.rs `rungs_quote`); tools/net/held_usdm_direct.py feeds this check
// the core's own compiled reply.
function approvedPieceFee(q) {
  return typeof q?.piece_fee_atomic === 'string' && /^[1-9]\d{0,38}$/.test(q.piece_fee_atomic) && typeof q.piece_fee_is_max === 'boolean';
}
function checkedSwapQuote(q, to, key, amount, digits) {
  const valid = q?.to === to && Number.isFinite(amount) && amount > 0 && (digits == null
    ? q[key] === amount && q.pieces === undefined && q.pieces_n === undefined
    : matchesPieceQuote(q, amount, q['swap_' + key], q['kept_' + key], q['fee_' + key], digits) && approvedPieceFee(q));
  if (!valid) throw new Error('The swap quote does not match your request. Nothing was submitted.');
  return q;
}
// A holding may be repainted or edited during the price or fee read. Only the
// same visible form can approve those numbers, including after the dialog closes.
function currentSwapForm(id, status, to, amount) {
  const field = document.getElementById(id + 'SwapAmt');
  const choice = document.querySelector('#' + id + 'SwapSeg .seg-btn.active');
  if (status.isConnected && choice?.dataset.to === to && Number(field?.value) === amount) return true;
  status.className = 'send-status err';
  status.textContent = 'The swap changed. Review the updated amount and destination. Nothing was submitted.';
  return false;
}
// A publication receipt describes the source transfer only. Each pooled piece has
// its own order. A private Bitcoin deposit instead opens a mixing plan.
async function submitHoldingSwap(command, key, amount, quote, privatePlan = false, transfer = null) {
  const unknown = 'Submission uncertain. Transfers may already have been sent. Check your history before trying again.';
  let r;
  const fee = Array.isArray(quote.pieces) ? { piece_fee_atomic: quote.piece_fee_atomic } : {};
  try { r = await walletCore(command, { to: quote.to, [key]: amount, ...fee, ...transfer }); }
  catch (_) { throw new Error(unknown); }
  // A-F357: a swap to USDm through a coin's own reserve that stopped partway says, from its saved order, where each piece stands
  if (r?.verdict === 'PARTIAL' && r.to === quote.to && directReportMatches(r, quote)) throw Object.assign(new Error(unknown), { report: r });
  if (r?.verdict !== 'PUBLISHED' || r.to !== quote.to) throw new Error(unknown);
  if (transfer && (r.sent_sats !== transfer.send_sats || r.fee_sats !== transfer.fee_sats)) throw new Error(unknown);
  if (Array.isArray(quote.pieces)) {
    if (!publishedPieces(r, quote) || r['kept_' + key] !== quote['kept_' + key]) throw new Error(unknown);
  } else if (!receiptId(r.txid) || !receiptId(privatePlan ? r.plan?.plan_id : r.swap_id)) {
    throw new Error(unknown);
  }
  return r;
}
async function btcSwapForm() {
  const panel = document.getElementById('btcHoldingPanel');
  const visible = panel.firstChild;
  const targets = await swapTargets('BTC');
  // A delayed registry reply must not replace another form opened in the meantime.
  if (!panel.isConnected || panel.firstChild !== visible) return;
  if (!targets.length) {
    panel.textContent = 'No swap routes are available for this coin.';
    return;
  }
  if (!targets.includes(state.btcSwapTo)) state.btcSwapTo = targets.includes('USDm') ? 'USDm' : targets[0];
  panel.innerHTML = '<div class="field-label eth-swap-to">Swap to</div><div class="seg seg-coins" id="btcSwapSeg">' +
      targets.map((t) => '<button class="seg-btn' + (state.btcSwapTo === t ? ' active' : '') + '" data-to="' + t + '" aria-label="To ' + t + '">' +
        '<img class="seg-coin" src="' + COIN_LOGO[t] + '" alt="" width="16" height="16">' + t + '</button>').join('') +
    '</div>' +
    '<div class="field-label">Amount</div>' + amountBox({ id: 'btcSwapAmt', ticker: 'BTC', purpose: 'swap', placeholder: '0.00000000' }) +
    '<div class="card-note" id="btcSwapQuote"></div>' +
    '<button class="btn btn-primary full" id="btcSwapGo">Swap</button><div class="send-status" id="btcSwapStatus"></div>';
  panel.querySelectorAll('#btcSwapSeg .seg-btn').forEach((b) => b.addEventListener('click', () => {
    state.btcSwapTo = b.dataset.to;
    panel.querySelectorAll('#btcSwapSeg .seg-btn').forEach((x) => x.classList.toggle('active', x === b));
    btcSwapPreview();
  }));
  document.getElementById('btcSwapAmt').addEventListener('input', () => btcSwapPreview());
  bindSwapAction('btcSwapGo', btcSwapGo);
}
let _btcSwapSeq = 0;
async function btcSwapPreview() {
  const el = document.getElementById('btcSwapQuote');
  const seq = ++_btcSwapSeq;
  const sats = paymentUnits(document.getElementById('btcSwapAmt')?.value || '');
  if (!el) return;
  if (!sats) { el.textContent = ''; return; }
  const btc = sats / 1e8;
  try {
    const q = await walletCore('wallet_btc_swap_quote', { to: state.btcSwapTo, btc });
    if (seq !== _btcSwapSeq) return;
    if (q.to !== 'USDm' && q.to !== 'SAT') { el.textContent = 'You receive ' + receivedText(q) + ', at the batches\' prices'; return; }
    el.textContent = q.to === 'USDm'
      ? 'You receive ≈ ' + Number(q.receive_usdm || 0).toLocaleString(undefined, { maximumFractionDigits: 2 }) + ' USDm, privately, in about ' + Math.ceil(Number(q.minutes || 0)) + ' min' + (q.backing_usd ? ' · ' + usdText(q.backing_usd) + ' stays as reserve backing' : '')
      : 'You receive ≈ ' + Number(q.receive_sat || 0).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' SAT at the last price';
  } catch (e) { if (seq === _btcSwapSeq) el.textContent = String((e && e.message) || e); }
}
async function btcSwapGo() {
  const to = state.btcSwapTo || 'USDm';
  const sats = paymentUnits(document.getElementById('btcSwapAmt').value);
  const st = document.getElementById('btcSwapStatus');
  if (!sats) { st.className = 'send-status err'; st.textContent = 'Enter a positive Bitcoin amount in whole satoshis.'; return; }
  const btc = sats / 1e8;
  let q, fee, terms;
  try {
    q = checkedSwapQuote(await walletCore('wallet_btc_swap_quote', { to, btc }), to, 'btc', btc);
    // the Bitcoin leg's own fee, read the way a send reads it (the deposit address is the bridge's; a placeholder of the same shape
    // prices it: one taproot output and change)
    if (!Number.isSafeInteger(q.sweep_sats) || q.sweep_sats < 0 || (to === 'USDm') !== (q.sweep_sats === 0) ||
        !Number.isSafeInteger(q.deposit_sats) || q.deposit_sats !== sats + q.sweep_sats) {
      throw new Error('Cannot verify the Bitcoin deposit and sweep. Nothing was submitted.');
    }
    fee = await walletCore('wallet_btc_send_quote', { to: (state.btcHolding || {}).receive_address, btc: q.deposit_sats / 1e8 });
    terms = bitcoinSpendTerms(fee, q.deposit_sats, q.usd_per_btc);
  } catch (e) { st.className = 'send-status err'; st.textContent = String((e && e.message) || e); return; }
  const { total, showBtc, dollars } = terms;
  const lines = [{ label: 'You swap', usd: dollars(sats), cost: true, detail: showBtc(sats) + ' from your own keys, on Bitcoin' }];
  if (to === 'USDm') {
    lines.push({ label: 'You receive', usd: q.receive_usdm, detail: 'USDm, minted privately to this wallet after the deposit rounds (~' + Math.ceil(Number(q.minutes || 0)) + ' min)' });
    lines.push({ label: 'Held as USDm\'s reserve backing', usd: q.backing_usd, cost: true, detail: 'USDm is minted at the chain\'s backing ratio: this share of your Bitcoin stays in the reserve' });
    lines.push({ label: 'Bitcoin fees of the private rounds', usd: q.bridge_fees_usd, cost: true, detail: 'paid to Bitcoin miners; the mixing itself is free' });
    if (Number(q.stays_btc) > 0) lines.push({ label: 'Stays in your Bitcoin', usd: q.stays_usd, detail: 'under the smallest deposit piece; it stays yours' });
  } else if (to !== 'SAT') {
    lines.push({ label: 'You receive', usd: q.receive_usd, detail: receivedText(q) });
  } else {
    lines.push({ label: 'You receive', usd: q.send_usd, detail: '≈ ' + Number(q.receive_sat || 0).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' SAT at the last price; the batch clearing price decides' });
  }
  if (q.sweep_sats) lines.push({ label: 'Bitcoin sweep fee', usd: dollars(q.sweep_sats), cost: true,
    detail: q.sweep_sats.toLocaleString() + ' sats included in the ' + showBtc(q.deposit_sats) + ' deposit' });
  lines.push({ label: 'Bitcoin network fee', usd: dollars(fee.fee_sats), cost: true,
    detail: fee.fee_sats.toLocaleString() + ' sats at ' + fee.fee_rate_sat_vb + ' sat/vB. Change to this wallet is ' + fee.change_sats.toLocaleString() + ' sats.' });
  lines.push({ label: 'Total Bitcoin spent', usd: dollars(total), cost: true, detail: showBtc(total) + ' including the deposit and network fee' });
  pushAppFee(lines, q);
  if (!currentSwapForm('btc', st, to, btc)) return;
  if (!(await confirmCost({ title: 'Swap ' + btc.toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' BTC to ' + to, confirmLabel: 'Swap', lines,
    warning: 'The Bitcoin leaves your keys for the bridge\'s reserve and cannot be called back. ' + (to === 'SAT' ? 'If the batch does not fill, your Bitcoin comes back to this wallet on its own.' : to !== 'USDm' ? 'It settles in two batches, each at its clearing price; a batch that does not fill gives back what went in (your Bitcoin, or the SAT it bought). No USDm is minted, so nothing is held as backing.' : 'Keep the wallet open while the private rounds run; closing it pauses them and loses nothing.') }))) return;
  if (!currentSwapForm('btc', st, to, btc)) return;
  st.className = 'send-status'; st.textContent = 'Signing with your own Bitcoin keys and sending to the bridge…';
  try {
    const r = await submitHoldingSwap('wallet_btc_swap', 'btc', btc, q, to === 'USDm',
      { send_sats: q.deposit_sats, fee_sats: fee.fee_sats, change_sats: fee.change_sats });
    st.className = 'send-status ok';
    st.textContent = '✓ Swap to ' + to + ' sent on Bitcoin · ' + r.txid.slice(0, 16) + '… · Settlement pending.';
    setTimeout(() => { renderBtcHolding(true); renderBalance(); }, 1500);
  } catch (e) {
    st.className = 'send-status err'; st.textContent = String((e && e.message) || e);
  }
}
{ const w = document.getElementById('btnBtcSwap'); if (w) w.addEventListener('click', () => { renderBtcHolding(true).then(btcSwapForm); }); }

// ⭐ B3-MIX / UI-SWAP — SWAP HELD ETHER: the one swap form for a coin cut into standard pieces (`coinSwapForm`; ONE ROW, lane eco
// 2026-12-07: this was its own copy, as SOL's was). The core cuts it into Ether's pieces (0.001 to 100 ETH), each sent from the
// person's own key to its own one-time deposit address.
{ const w = document.getElementById('ethSwap'); if (w) w.addEventListener('click', () => { renderEthHolding(true).then(() => coinSwapForm({ id: 'eth', coin: 'ETH', chain: 'Ethereum', key: 'eth', digits: 9, quote: 'wallet_eth_swap_quote', swap: 'wallet_eth_swap', render: renderEthHolding })); }); }

// ⭐ ONE ROW (lane eco, 2026-12-07) — the targets a held coin's swap offers, read from the coin table (`wallet_bridge_coins`): SAT, USDm,
// and every other coin with a SAT pool. A coin added as one row of `bridge_assets::COINS` is offered here with no page edit.
async function swapTargets(sym) {
  await loadBridgeCoins().catch(() => {});
  if (!hasSatPool(satCoinRow(sym))) return reserveCoin(sym) ? ['USDm'] : [];
  return ['SAT', 'USDm'].concat(BRIDGE_COINS.filter((c) => hasSatPool(c) && c.sym !== sym).map((c) => c.sym));
}

// The wallet's cash-in fee on a reserve mint (0.10 % of the USDm, owed when it mints), where a quote names it.
function pushCashInFee(lines, q) {
  if (q && q.cash_in_fee_usd != null) lines.push(appFeeLine('Wallet cash-in fee (0.10 %, owed when it mints)', q.cash_in_fee_usd));
}
// ⭐ A-F357 — a pieced coin's swap preview. To USDm from a coin with a reserve of its own (the quote names it, `via`), every piece is
// its own deposit to that reserve; otherwise the pieces go through the SAT pools (to USDm, on to Monero's reserve).
function pieceSwapText(q, coin, key, to, n) {
  const direct = to === 'USDm' && !!q.via;
  const route = direct ? ', each deposited to ' + q.via
    : ' through the SAT pools' + (q.receive_usdm != null ? ' and ' + (q.via_coin || 'Monero') + '\'s reserve' : '');
  return n(q['swap_' + key]) + ' ' + coin + ' in ' + q.pieces_n + ' standard piece' + (q.pieces_n === 1 ? '' : 's') + ' to ' + to + route +
    (q.receive_usdm != null ? ' · ≈ ' + Number(q.receive_usdm).toLocaleString(undefined, { maximumFractionDigits: 2 }) + ' USDm' : '') +
    (Number(q['kept_' + key]) > 0 ? ' · ' + n(q['kept_' + key]) + ' ' + coin + ' stays held' : '');
}
// ⭐ A-F357 — a swap to USDm through a coin's own reserve that stopped partway (`verdict: 'PARTIAL'`) or was reopened, read from its
// saved order (`holdings::usdm_direct_report`). The report must name every piece of the quote, in order, each in one state.
// Each piece also names where it ends (`outcome`), and the report's flags must agree with them: `delivered` only when every piece is
// final, `settled` only when nothing is pending or unresolved (Codex review of 786501c2b).
function directReportMatches(r, quote) {
  const states = ['submitted', 'uncertain', 'not_sent'];
  const outcomes = ['final', 'pending', 'recovered', 'unresolved', 'not_sent'];
  const count = (f, v) => r.pieces.filter((p) => p[f] === v).length;
  return Array.isArray(r?.pieces) && Array.isArray(quote?.pieces) && r.pieces.length === quote.pieces_n && r.pieces_n === quote.pieces_n
    && r.pieces.every((p, i) => p?.piece === quote.pieces[i] && states.includes(p.state) && outcomes.includes(p.outcome)
      && (p.state !== 'submitted' || (receiptId(p.txid) && receiptId(p.swap_id))) && (p.state === 'not_sent') === (p.outcome === 'not_sent'))
    && states.every((s) => count('state', s) === r[s + '_n']) && outcomes.slice(0, 4).every((o) => count('outcome', o) === r[o + '_n'])
    && r.delivered === (r.pieces_n > 0 && r.final_n === r.pieces_n) && r.settled === (r.pending_n === 0 && r.unresolved_n === 0)
    && r.done === (r.settled && r.fee_open_n === 0);
}
// Where the swap stands, then what was submitted, what is uncertain and what was never sent, in the coin and in USDm, the network fees
// (paid, and for Ether fees awaiting finality their maximum), every unresolved piece with why, and every piece that differs from its order.
function directSwapText(r, coin, key, n) {
  const usd = (v) => Number(v || 0).toLocaleString(undefined, { maximumFractionDigits: 8 });
  const pieces = (m) => m + ' piece' + (m === 1 ? '' : 's');
  const out = [];
  if (r.stopped) out.push('Stopped after ' + (r.submitted_n + r.uncertain_n) + ' of ' + r.pieces_n + ' pieces: ' + String(r.stopped).replace(/\.$/, '') + '.');
  if (r.delivered) out.push('Every piece delivered: ' + usd(r.usdm_final) + ' USDm credited for good.');
  else if (r.settled) out.push(r.final_n + ' of ' + r.pieces_n + ' pieces delivered (' + usd(r.usdm_final) + ' USDm credited for good)'
    + (r.recovered_n > 0 ? ', ' + r.recovered_n + ' returned to you' : '') + (r.not_sent_n > 0 ? ', ' + r.not_sent_n + ' never left your key' : '') + '.');
  else out.push(r.final_n + ' of ' + r.pieces_n + ' pieces delivered so far' + (r.pending_n > 0 ? ', ' + r.pending_n + ' waiting for their USDm to settle' : '')
    + (r.recovered_n > 0 ? ', ' + r.recovered_n + ' returned to you' : '')
    + (r.unresolved_n > 0 ? ', ' + r.unresolved_n + ' unresolved' : '') + '.');
  if (r.submitted_n > 0) out.push('Sent: ' + n(r['submitted_' + key]) + ' ' + coin + ' in ' + pieces(r.submitted_n) + ', originally quoted for ' + usd(r.usdm_submitted) + ' USDm'
    + (r.final_n > 0 ? ' (' + r.final_n + ' of ' + r.submitted_n + ' credited for good, ' + usd(r.usdm_final) + ' USDm)' : '') + '.');
  if (r.uncertain_n > 0) out.push('Uncertain: ' + n(r['uncertain_' + key]) + ' ' + coin + ' in ' + pieces(r.uncertain_n) + ' may have left your key; its deposit stays open in Swap history.');
  if (r.not_sent_n > 0) out.push('Not sent: ' + n(r['not_sent_' + key]) + ' ' + coin + ' in ' + pieces(r.not_sent_n) + ' stays in your ' + coin + '.');
  if (r.submitted_n > 0) out.push('Network fees: ' + n(r['fee_paid_' + key]) + ' ' + coin + ' paid'
    + (r.fee_open_n > 0 ? ', at most ' + n(r['fee_open_' + key]) + ' ' + coin + ' more for ' + pieces(r.fee_open_n) + ' awaiting final fee confirmation' : '') + '.');
  const open = r.pieces.filter((p) => p.outcome === 'unresolved' && p.matches !== false && p.why);
  if (open.length) out.push('Unresolved: ' + open.map((p) => n(p.piece) + ' ' + coin + ' (' + p.why + ')').join('; ') + '.');
  const wrong = r.pieces.filter((p) => p.state === 'submitted' && p.matches === false);
  if (wrong.length) out.push('Does not match its order: ' + wrong.map((p) => n(p.piece) + ' ' + coin + ' (' + p.why + ')').join('; ') + '.');
  return out.join(' ');
}
// One piece's network fee line of a pieced coin's confirmation: the quote's own figure, named a maximum where it is one (Ether's).
function pieceFeeLine(q, coin, key, chain, n) {
  return { label: chain + ' network fees', usd: q.fee_usd, cost: true,
    detail: (q.piece_fee_is_max ? 'at most ' : '') + n(q['fee_' + key]) + ' ' + coin + ', one send a piece, paid to ' + chain };
}
// Reopening the swap: every saved swap of this coin to USDm that is still settling, piece by piece against its records.
async function showDirectSwaps(c, n) {
  const el = document.getElementById(c.id + 'SwapOpen');
  if (!el) return;
  let r;
  try { r = await walletCore('wallet_usdm_direct_swaps', { coin: c.coin }); }
  catch (e) { el.textContent = 'Your earlier swaps to USDm could not be read: ' + String((e && e.message) || e); return; }
  el.replaceChildren(...(r?.swaps || []).filter((s) => Array.isArray(s?.pieces)).map((s) => {
    const line = document.createElement('div');
    line.textContent = 'Swap to USDm on ' + new Date(s.opened_ms).toLocaleString() + ': ' + directSwapText(s, c.coin, c.key, n);
    return line;
  }));
}
// ⭐⭐ B5-WALLET — ONE SWAP FORM FOR EVERY HELD COIN CUT INTO STANDARD PIECES (Ether, SOL and Zcash; ONE ROW): the core cuts the amount
// into the coin's standard pieces, each sent from the person's own key to its own deposit address; every cost in dollars first where
// the coin has a dollar figure. To USDm, each piece is its own deposit to the coin's own reserve, which mints the USDm (A-F357,
// `holdings::usdm_direct_swap`); a coin with no reserve goes through the pools to Monero's (`usdm_hops_tick`), whatever screen is open.
// `c`: { id, coin, chain, key, digits, quote, swap, render }.
async function coinSwapForm(c) {
  const panel = document.getElementById(c.id + 'Panel');
  const h = state[c.id] || {};
  const pick = c.id + 'SwapTo';
  c.targets = await swapTargets(c.coin);
  if (!c.targets.length) {
    panel.textContent = 'No swap routes are available for this coin.';
    return;
  }
  if (!c.targets.includes(state[pick])) state[pick] = c.targets[0];
  const n = (v) => Number(v || 0).toLocaleString(undefined, { maximumFractionDigits: c.digits });
  panel.innerHTML = '<div class="card-note" id="' + c.id + 'SwapOpen"></div>' +
    '<div class="field-label eth-swap-to">Swap to</div><div class="seg seg-coins" id="' + c.id + 'SwapSeg">' +
      c.targets.map((t) => '<button class="seg-btn' + (state[pick] === t ? ' active' : '') + '" data-to="' + t + '" aria-label="To ' + t + '">' +
        '<img class="seg-coin" src="' + COIN_LOGO[t] + '" alt="" width="16" height="16">' + t + '</button>').join('') +
    '</div>' +
    '<div class="field-label">Amount</div>' + amountBox({ id: c.id + 'SwapAmt', ticker: c.coin, purpose: 'swap' }) +
    '<div class="card-note" id="' + c.id + 'SwapQuote"></div>' +
    '<button class="btn btn-primary full" id="' + c.id + 'SwapGo">Swap</button><div class="send-status" id="' + c.id + 'SwapStatus"></div>';
  showDirectSwaps(c, n);
  let seq = 0;
  async function preview() {
    const el = document.getElementById(c.id + 'SwapQuote');
    const amt = parseFloat((document.getElementById(c.id + 'SwapAmt') || {}).value || '0');
    if (!el) return;
    if (!(amt > 0)) { el.textContent = ''; return; }
    const my = ++seq;
    try {
      const q = await walletCore(c.quote, { to: state[pick], [c.key]: amt });
      if (my !== seq) return;
      el.textContent = pieceSwapText(q, c.coin, c.key, state[pick], n);
    } catch (e) { if (my === seq) el.textContent = String((e && e.message) || e); }
  }
  async function go() {
    const to = state[pick];
    const amt = parseFloat(document.getElementById(c.id + 'SwapAmt').value || '0');
    const st = document.getElementById(c.id + 'SwapStatus');
    if (!(amt > 0)) { st.className = 'send-status err'; st.textContent = 'Enter a ' + c.coin + ' amount above 0.'; return; }
    let q;
    try { q = checkedSwapQuote(await walletCore(c.quote, { to, [c.key]: amt }), to, c.key, amt, c.digits); } catch (e) { st.className = 'send-status err'; st.textContent = String((e && e.message) || e); return; }
    const usdm = to === 'USDm';
    const direct = usdm && !!q.via;
    const via = q.via_coin || 'Monero';
    const usdmText = '≈ ' + Number(q.receive_usdm || 0).toLocaleString(undefined, { maximumFractionDigits: 2 }) + ' USDm in this wallet: ';
    const lines = [
      { label: 'You swap', usd: q.swap_usd, detail: n(q['swap_' + c.key]) + ' ' + c.coin + ' from your own key, in ' + q.pieces_n + ' standard piece' + (q.pieces_n === 1 ? '' : 's') + ', each to its own deposit address' },
      direct
        ? { label: 'You receive', usd: q.receive_usdm, detail: usdmText + 'each piece is its own deposit to ' + q.via + ', which mints your USDm once the deposit confirms' }
        : usdm
        ? { label: 'You receive', usd: q.receive_usdm, detail: usdmText + 'the pools pay ' + via + ' to a fresh address of your own, then ' + via + '\'s reserve mints your USDm (two batches, then the reserve)' }
        : { label: 'You receive', usd: q.swap_usd, detail: to === 'SAT' ? 'SAT at the batch clearing price' : to + ' in your own ' + to + ' holding, through the SAT pools (two batches, each at its clearing price)' },
      pieceFeeLine(q, c.coin, c.key, c.chain, n),
    ];
    if (usdm) lines.push({ label: 'Held as USDm\'s reserve backing', usd: q.backing_usd, cost: true, detail: 'USDm is minted at the chain\'s backing ratio: this share of the ' + (direct ? c.coin : via) + ' stays in the reserve' });
    pushAppFee(lines, q);
    pushCashInFee(lines, q);
    if (Number(q['kept_' + c.key]) > 0) lines.push({ label: 'Stays in your ' + c.coin, usd: null, detail: n(q['kept_' + c.key]) + ' ' + c.coin + ' under the smallest piece; it stays yours' });
    if (!currentSwapForm(c.id, st, to, amt)) return;
    if (!(await confirmCost({ title: 'Swap ' + n(q['swap_' + c.key]) + ' ' + c.coin + ' to ' + to, confirmLabel: 'Swap', lines,
      warning: (q.swap_usd != null ? '' : 'No dollar price available for ' + c.coin + ' on this chain yet: the amounts above are in ' + c.coin + '. ') +
        'The ' + c.coin + ' leaves your key for the bridge\'s vault and cannot be called back. ' + (direct
          ? 'Each piece mints at the chain\'s price once its deposit confirms.'
          : 'Each piece settles in its batch at the clearing price; a batch that does not fill gives back what went in.') }))) return;
    if (!currentSwapForm(c.id, st, to, amt)) return;
    st.className = 'send-status'; st.textContent = 'Sending each piece from your own ' + c.coin + ' key to the bridge…';
    try {
      const r = await submitHoldingSwap(c.swap, c.key, amt, q);
      st.className = 'send-status ok';
      st.textContent = '✓ ' + r.pieces.length + ' piece' + (r.pieces.length === 1 ? '' : 's') + ' sent · Settlement pending for ' + to + '.';
      setTimeout(() => { c.render(true); renderBalance(); }, 1500);
    } catch (e) {
      st.className = 'send-status err';
      st.textContent = e && e.report ? directSwapText(e.report, c.coin, c.key, n) : String((e && e.message) || e);
      if (e && e.report) setTimeout(() => { c.render(true); renderBalance(); }, 1500);
    }
  }
  panel.querySelectorAll('#' + c.id + 'SwapSeg .seg-btn').forEach((b) => b.addEventListener('click', () => {
    state[pick] = b.dataset.to;
    panel.querySelectorAll('#' + c.id + 'SwapSeg .seg-btn').forEach((x) => x.classList.toggle('active', x === b));
    preview();
  }));
  document.getElementById(c.id + 'SwapAmt').addEventListener('input', preview);
  bindSwapAction(c.id + 'SwapGo', go);
}

// ⭐ UI-SOL-SWAP — SWAP HELD SOL: the one swap form for a coin cut into standard pieces (`coinSwapForm`; ONE ROW, lane eco 2026-12-07:
// this was its own copy). SOL's pieces run 0.01 to 1,000 SOL, each sent from the person's own key to its own one-time deposit account;
// where the chain marks no SOL price the confirmation says the amounts are in SOL.
{ const w = document.getElementById('solSwap'); if (w) w.addEventListener('click', () => { renderSolHolding(true).then(() => coinSwapForm({ id: 'sol', coin: 'SOL', chain: 'Solana', key: 'sol', digits: 9, quote: 'wallet_sol_swap_quote', swap: 'wallet_sol_swap', render: renderSolHolding })); }); }

// ⭐⭐ NATIVE HOLDINGS H2 — the Monero this wallet holds under keys from its own 24 words, kept by Monero's own wallet program (the
// core starts it): the same row, Receive (an address of the person's own and its `monero:` QR) and Send as Bitcoin's, every cost in
// dollars first. A wait says what it waits on (the Monero wallet starting, the route to Monero), never a bare spinner.
// ⛔ COIN-RECEIVE-RACE (lane o1, 2026-12-01): a render in flight is awaited, never skipped (as `coinHolding` and `renderBtcHolding`).
function renderXmrHolding(force) {
  const amt = document.getElementById('xmrHoldingAmt');
  if (!amt) return Promise.resolve(state.xmrHolding);
  return readHolding('xmrHolding', force, 30000, session => renderXmrHoldingNow(amt, session));
}
async function renderXmrHoldingNow(amt, session) {
  const sub = document.getElementById('xmrHoldingSub'), usd = document.getElementById('xmrHoldingUsd');
  if (!state.xmrHolding) sub.textContent = 'Starting your Monero wallet…';
  try {
    // PRICE-INSTANT: the remembered amount and price paint before Monero answers (`paintHolding`)
    const h = await paintHolding({ id: 'xmr', ticker: 'XMR', key: 'xmr', digits: 12, amtEl: amt, usdEl: usd,
      known: state.xmrHolding ? Number(state.xmrHolding.xmr || 0) : null }, () => walletCore('wallet_xmr_holding'));
    if (!holdingCurrent(session)) return null;
    state.xmrHolding = h;
    sub.textContent = Number(h.arriving_xmr) > 0
      ? Number(h.arriving_xmr).toLocaleString(undefined, { maximumFractionDigits: 12 }) + ' XMR unlocking — Monero spends it after 10 confirmations'
      : (Number(h.xmr) > 0 ? 'On Monero, held by the keys of your 24 words' : 'Hold Monero under your own keys — nothing to pay to hold it');
  } catch (e) {
    if (!holdingCurrent(session)) return null;
    state.xmrHolding = null;
    amt.textContent = '— XMR';
    usd.textContent = 'Checking Monero balance…';
    if (typeof setTotalPart === 'function') setTotalPart('xmr', null, true);
    sub.textContent = String((e && e.message) || e).slice(0, 160);
  }
  return state.xmrHolding;
}
async function xmrReceive() {
  const panel = document.getElementById('xmrHoldingPanel');
  // RECEIVE-WAITS-BY-ITSELF: Monero's own wallet program may still be starting (the core waits ≤ 60 s for it); the panel says so and asks again
  await receiveWhenReady(panel, renderXmrHolding, 'Getting your Monero address', () => document.getElementById('xmrHoldingSub').textContent, (h) => {
    panel.innerHTML = depositBlockHtml('Send Monero to your own address', h.receive_address,
      'It stays yours, on Monero, under the keys of your 24 words. Holding it costs nothing; Monero unlocks it after 10 confirmations.');
    fillDepositBlock(panel, 'XMR', h.receive_address);
  });
}
function xmrSendForm() {
  const panel = document.getElementById('xmrHoldingPanel');
  const h = state.xmrHolding || {};
  panel.innerHTML = '<div class="field-label">Pay to</div>' +
    '<textarea class="addr-input" id="xmrSendTo" rows="2" spellcheck="false" placeholder="A Monero address"></textarea>' +
    '<div class="field-label">Amount</div>' + amountBox({ id: 'xmrSendAmt', ticker: 'XMR', purpose: 'send', placeholder: '0.000000000000' }) +
    '<button class="btn btn-primary full" id="xmrSendGo">Send XMR</button><div class="send-status" id="xmrSendStatus"></div>';
  document.getElementById('xmrSendGo').onclick = xmrSendGo;
}
function xmrSendGo() {
  const ids = {To:'xmrSendTo', SendAmt:'xmrSendAmt', Go:'xmrSendGo', Status:'xmrSendStatus'};
  return reviewedNativeSend({ coin:'XMR', chain:'Monero', places:12, txid:/^(?!0{64}$)[0-9a-f]{64}$/i,
    quote:'wallet_xmr_send_quote', send:'wallet_xmr_send' }, k => document.getElementById(ids[k]), renderXmrHolding);
}
// A user can reopen the card while its native command is still pending.
// Keep the active choice until its reply, independent of the button's
// lifetime. This is local to the open wallet and never a payment receipt.
const activeNativeSends = new Set();
async function reviewedNativeSend(c, el, render) {
  const btn = el('Go'), st = el('Status'), dest = el('To'), input = el('SendAmt');
  if (btn.disabled) return;
  const to = dest.value.trim(), text = input.value, d = paymentDecimal(text);
  const scale = d && c.places + d.power;
  const error = message => { st.className = 'send-status err'; st.textContent = message; };
  if (!to || !d || scale < 0 || d.significant.length + scale > 39) {
    return error('Enter the complete address and a positive amount in whole network units.');
  }
  const units = d.significant + '0'.repeat(scale);
  const format = n => atomicDecimal(n, c.places);
  const shown = format(units) + ' ' + c.coin;
  const network = state.net, revision = _paymentRevision, view = state.view;
  const session = state.holdings;
  const current = () => btn.isConnected && session === state.holdings && network === state.net && view === state.view &&
    revision === _paymentRevision && input.value === text && dest.value.trim() === to;
  const changed = 'The payment changed. Review it again. Nothing was sent.';
  const uncertain = 'Payment status uncertain. Check your history before sending again.';
  for (const pending of activeNativeSends) {
    if (pending.session === session && pending.network === network && pending.command === c.send &&
        pending.to === to && pending.units === units) {
      return error('This payment is already being reviewed or submitted. Check its status before sending again.');
    }
  }
  const intent = { session, network, command:c.send, to, units };
  activeNativeSends.add(intent);
  let submitted = false;
  btn.disabled = true;
  st.className = 'send-status';
  st.textContent = 'Checking the network fee…';
  try {
    const q = await walletCore(c.quote, { to, send_atomic: units });
    if (!current()) return error(changed);
    if (!walletReplyOk(q) || q.send_atomic !== units || typeof q.fee_atomic !== 'string' || !/^[1-9]\d{0,38}$/.test(q.fee_atomic) ||
        [q.send_usd,q.fee_usd].some(v => v != null && (!Number.isFinite(v) || v <= 0))) {
      return error('Cannot verify the amount or fee. Nothing was sent.');
    }
    const fee = q.fee_atomic;
    const debit = BigInt(units) + BigInt(fee);
    const limit = 1n << BigInt(c.bits || 64);
    if (debit >= limit) return error('The total is outside the supported range. Nothing was sent.');
    const maximum = format(debit) + ' ' + c.coin;
    const affordable = () => {
      const available = holdingUnits(c.coin, c.places);
      if (available == null || available >= limit) {
        error('Cannot verify the spendable ' + c.coin + ' balance. Nothing was sent.');
      } else if (available < debit) {
        error('This payment needs up to ' + maximum + ' including the network fee. Only ' +
          format(available) + ' ' + c.coin + ' is spendable. Nothing was sent.');
      } else return true;
      return false;
    };
    if (!affordable()) return;
    const dollars = q.send_usd == null || q.fee_usd == null ? null : q.send_usd + q.fee_usd;
    st.textContent = '';
    const approved = await confirmCost({ title: 'Send ' + shown, confirmLabel: 'Send',
      lines: [{ label: 'You send', usd: q.send_usd, detail: shown + ' to ' + to + ' on ' + c.chain },
        { label: c.chain + ' network fee', usd: q.fee_usd, cost: true, detail: 'At most ' + format(fee) + ' ' + c.coin },
        { label: 'Maximum debit', usd: dollars, cost: true, detail: maximum + ' including the network fee' }],
      warning: 'Check the full address. This transfer cannot be undone.' });
    if (!approved) return;
    if (!current()) return error(changed);
    if (!affordable()) return;
    st.textContent = 'Signing and submitting the payment…';
    submitted = true;
    const r = await walletCore(c.send, { to, send_atomic: units, fee_atomic: fee });
    if (!walletReplyOk(r) || r.verdict !== 'PUBLISHED' || r.sent_atomic !== units || r.fee_atomic !== fee ||
        typeof r.txid !== 'string' || !c.txid.test(r.txid)) return error(uncertain);
    st.textContent = shown + ' submitted on ' + c.chain + ' · confirmation pending · ' + r.txid.slice(0, 18) +
      '… · Maximum debit ' + maximum + ' including the network fee';
    setTimeout(() => { if (session === state.holdings && network === state.net) render(true); }, 1500);
  } catch (e) {
    error(submitted ? uncertain : 'Cannot quote the payment. ' + String(e?.message || e));
  } finally {
    activeNativeSends.delete(intent);
    btn.disabled = false;
    // A missing reply may still have moved money. Clear only the submitted
    // draft and preserve edits the user made while waiting for a reply.
    if (submitted && current()) {
      input.value = '';
      const field = amtFieldOf(input);
      if (field) {
        field.querySelector('.amt-usd').value = '';
        amtLeaveMax(field);
        amtAlt(field);
      }
    }
  }
}
// ⭐⭐ S1b — SWAP the Monero this wallet holds: to SAT or another coin through the SAT pools (paid to the person's own holding of it),
// or to USDm through Monero's own reserve (ONE ROW, lane eco 2026-12-07: the Buy card's deposit, paid from the person's own Monero keys,
// minted by the wallet's runner whatever screen is open). The targets come from the coin table (`swapTargets`).
async function xmrSwapForm() {
  const panel = document.getElementById('xmrHoldingPanel');
  const h = state.xmrHolding || {};
  const targets = await swapTargets('XMR');
  if (!targets.length) {
    panel.textContent = 'No swap routes are available for this coin.';
    return;
  }
  if (!targets.includes(state.xmrSwapTo)) state.xmrSwapTo = targets.includes('BTC') ? 'BTC' : targets[0];
  panel.innerHTML = '<div class="field-label eth-swap-to">Swap to</div><div class="seg seg-coins" id="xmrSwapSeg">' +
      targets.map((t) => '<button class="seg-btn' + (state.xmrSwapTo === t ? ' active' : '') + '" data-to="' + t + '" aria-label="To ' + t + '">' +
        '<img class="seg-coin" src="' + COIN_LOGO[t] + '" alt="" width="16" height="16">' + t + '</button>').join('') +
    '</div>' +
    '<div class="field-label">Amount</div>' + amountBox({ id: 'xmrSwapAmt', ticker: 'XMR', purpose: 'swap', placeholder: '0.000000000000' }) +
    '<div class="card-note" id="xmrSwapQuote"></div>' +
    '<button class="btn btn-primary full" id="xmrSwapGo">Swap</button><div class="send-status" id="xmrSwapStatus"></div>';
  panel.querySelectorAll('#xmrSwapSeg .seg-btn').forEach((b) => b.addEventListener('click', () => {
    state.xmrSwapTo = b.dataset.to;
    panel.querySelectorAll('#xmrSwapSeg .seg-btn').forEach((x) => x.classList.toggle('active', x === b));
    xmrSwapPreview();
  }));
  document.getElementById('xmrSwapAmt').addEventListener('input', () => xmrSwapPreview());
  bindSwapAction('xmrSwapGo', xmrSwapGo);
}
let _xmrSwapSeq = 0;
async function xmrSwapPreview() {
  const el = document.getElementById('xmrSwapQuote');
  const xmr = parseFloat((document.getElementById('xmrSwapAmt') || {}).value || '0');
  if (!el) return;
  if (!(xmr > 0)) { el.textContent = ''; return; }
  const seq = ++_xmrSwapSeq;
  try {
    const q = await walletCore('wallet_xmr_swap_quote', { to: state.xmrSwapTo, xmr });
    if (seq !== _xmrSwapSeq) return;
    el.textContent = q.to === 'USDm'
      ? 'You receive ' + Number(q.receive_usdm || 0).toLocaleString(undefined, { maximumFractionDigits: 2 }) + ' USDm, minted by Monero\'s reserve' + (q.backing_usd ? ' · ' + usdText(q.backing_usd) + ' stays as reserve backing' : '')
      : q.to !== 'SAT'
        ? 'You receive ' + receivedText(q)
        : 'You receive ≈ ' + Number(q.receive_sat || 0).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' SAT at the last price';
  } catch (e) { if (seq === _xmrSwapSeq) el.textContent = String((e && e.message) || e); }
}
async function xmrSwapGo() {
  const to = state.xmrSwapTo || 'BTC';
  const xmr = parseFloat(document.getElementById('xmrSwapAmt').value || '0');
  const st = document.getElementById('xmrSwapStatus');
  if (!(xmr > 0)) { st.className = 'send-status err'; st.textContent = 'Enter a Monero amount above 0.'; return; }
  let q;
  st.className = 'send-status'; st.textContent = 'Reading the SAT pools\' prices…';
  try { q = checkedSwapQuote(await walletCore('wallet_xmr_swap_quote', { to, xmr }), to, 'xmr', xmr); }
  catch (e) { st.className = 'send-status err'; st.textContent = String((e && e.message) || e); return; }
  st.textContent = '';
  const x12 = (v) => Number(v || 0).toLocaleString(undefined, { maximumFractionDigits: 12 });
  const lines = to === 'USDm'
    ? [{ label: 'You swap', usd: q.send_usd, detail: x12(q.deposit_xmr) + ' XMR from your own keys to Monero\'s reserve, on Monero' },
      { label: 'You receive', usd: q.receive_usdm, detail: Number(q.receive_usdm || 0).toLocaleString(undefined, { maximumFractionDigits: 2 }) + ' USDm, minted to this wallet once Monero confirms the deposit, with the wallet open on any screen' },
      { label: 'Held as USDm\'s reserve backing', usd: q.backing_usd, cost: true, detail: 'USDm is minted at the chain\'s backing ratio: this share of your Monero stays in the reserve' },
      { label: 'Monero network fee', usd: q.network_fee_usd, cost: true, detail: x12(q.network_fee_xmr) + ' XMR, paid to Monero miners' }]
    : [{ label: 'You swap', usd: q.send_usd, detail: xmr.toLocaleString(undefined, { maximumFractionDigits: 12 }) + ' XMR from your own keys, on Monero' },
      to !== 'SAT'
        ? { label: 'You receive', usd: q.receive_usd, detail: receivedText(q) }
        : { label: 'You receive', usd: q.send_usd, detail: '≈ ' + Number(q.receive_sat || 0).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' SAT at the last price; the batch clearing price decides' },
      { label: 'Monero network fee', usd: null, detail: 'Monero\'s own fee, shown by Monero when it sends' }];
  if (to === 'USDm' && Number(q.stays_xmr) > 0) lines.push({ label: 'Stays in your Monero', usd: null, detail: x12(q.stays_xmr) + ' XMR the deposit does not need; it stays yours' });
  if (to !== 'USDm') pushAppFee(lines, q);
  else pushCashInFee(lines, q);
  if (!currentSwapForm('xmr', st, to, xmr)) return;
  if (!(await confirmCost({ title: 'Swap ' + xmr.toLocaleString(undefined, { maximumFractionDigits: 12 }) + ' XMR to ' + to, confirmLabel: 'Swap', lines,
    warning: to === 'USDm'
      ? 'The Monero leaves your keys for the bridge\'s reserve. If the deposit never mints, you can take it back to your own Monero from Swap history at any time — its address commits to your own wallet, so nobody can send it anywhere else.'
      : 'The Monero leaves your keys for the bridge\'s reserve. If the deposit never mints, you can take it back to your own Monero from Swap history at any time. A batch that does not fill sends your Monero back to your own Monero keys on its own, never loses it.' }))) return;
  if (!currentSwapForm('xmr', st, to, xmr)) return;
  st.className = 'send-status'; st.textContent = 'Monero is signing and sending it to the bridge from your own keys…';
  try {
    const r = await submitHoldingSwap('wallet_xmr_swap', 'xmr', xmr, q);
    st.className = 'send-status ok';
    st.textContent = '✓ Swap to ' + to + ' sent on Monero · ' + r.txid.slice(0, 16) + '… · Settlement pending.';
    setTimeout(() => { renderXmrHolding(true); renderBalance(); }, 1500);
  } catch (e) {
    st.className = 'send-status err'; st.textContent = String((e && e.message) || e);
  }
}
{ const w = document.getElementById('btnXmrSwap'); if (w) w.addEventListener('click', () => { renderXmrHolding(true).then(xmrSwapForm); }); }
// ⭐⭐ NATIVE HOLDINGS H3+ — ONE ROW SHAPE FOR EVERY COIN HELD UNDER THE PERSON'S OWN KEYS (Ether now; Solana and Zcash reuse it): the
// coin's logo, amount and dollars, Receive (an address of the person's own and its QR) and Send (every cost in dollars first). The
// Bitcoin and Monero rows keep their own code (their swaps); a new coin is one entry here, never a copy of a row.
function coinHolding(c) {
  const el = (k) => document.getElementById(c.id + k);
  // ⛔ COIN-RECEIVE-RACE (lane o1, 2026-12-01): a render already in flight is AWAITED, never skipped. It returned the not-yet-filled
  // state, so Receive tapped while the card's first render waited on the wallet core showed "No … address to show yet" for good
  // (MEASURED: run 26's ui-live-sol-holding — no address in 120 s, no QR asked for; pin ui-pins/coin_receive_race.test.mjs, red before).
  function render(force) {
    if (!el('Amt')) return Promise.resolve(state[c.id]);
    return readHolding(c.id, force, 30000, renderNow);
  }
  async function renderNow(session) {
    try {
      // PRICE-INSTANT: the remembered amount and price paint before the coin's chain answers (`paintHolding`)
      const h = await paintHolding({ id: c.id, ticker: c.coin, key: c.key, digits: c.digits, amtEl: el('Amt'), usdEl: el('Usd'),
        known: state[c.id] ? Number(state[c.id][c.key] || 0) : null }, () => walletCore(c.cmd));
      if (!holdingCurrent(session)) return null;
      state[c.id] = h;
      const n = (v) => Number(v || 0).toLocaleString(undefined, { maximumFractionDigits: c.digits });
      el('Sub').textContent = h.outgoing_pending === true ? 'Outgoing payment pending · spendable ' + atomicDecimal(h.spendable_atomic, c.places) + ' ' + c.coin
        : Number(h['arriving_' + c.key]) > 0 ? n(h['arriving_' + c.key]) + ' ' + c.coin + ' arriving — spendable once ' + c.chain + ' finalizes it'
        : (Number(h[c.key]) > 0 ? 'On ' + c.chain + ', held by the key of your 24 words' : 'Hold ' + c.name + ' under your own key — nothing to pay to hold it');
    } catch (e) {
      if (!holdingCurrent(session)) return null;
      state[c.id] = null;
      el('Amt').textContent = '— ' + c.coin;
      el('Usd').textContent = 'Checking ' + c.chain + ' balance…';
      if (typeof setTotalPart === 'function') setTotalPart(c.id, null, true);
      el('Sub').textContent = String((e && e.message) || e).slice(0, 160);
    }
    return state[c.id];
  }
  async function receive() {
    const panel = el('Panel');
    // RECEIVE-WAITS-BY-ITSELF: one tap ends on the address; while the coin's chain has not answered the panel says why and asks again
    await receiveWhenReady(panel, render, 'Getting your ' + c.name + ' address', () => el('Sub').textContent, (h) => {
      panel.innerHTML = depositBlockHtml('Send ' + c.name + ' to your own address', h.receive_address, 'It stays yours, on ' + c.chain + ', under the key of your 24 words. Holding it costs nothing.');
      fillDepositBlock(panel, c.coin, h.receive_address);
    });
  }
  function sendForm() {
    if (el('Go')?.disabled) return;
    const panel = el('Panel'), h = state[c.id] || {};
    panel.innerHTML = '<div class="field-label">Pay to</div><textarea class="addr-input" id="' + c.id + 'To" rows="2" spellcheck="false" placeholder="A ' + c.name + ' address"></textarea>' +
      '<div class="field-label">Amount</div>' + amountBox({ id: c.id + 'SendAmt', ticker: c.coin, purpose: 'send' }) +
      '<button class="btn btn-primary full" id="' + c.id + 'Go">Send ' + c.coin + '</button><div class="send-status" id="' + c.id + 'Status"></div>';
    el('Go').onclick = reviewedSend;
  }
  function reviewedSend() { return reviewedNativeSend(c, el, render); }
  const r = el('Receive'), sd = el('Send');
  if (r) r.addEventListener('click', () => { receive(); });
  if (sd) sd.addEventListener('click', () => { render(true).then(sendForm); });
  return render;
}
const renderEthHolding = coinHolding({ id: 'eth', coin: 'ETH', name: 'Ether', chain: 'Ethereum', key: 'eth', arg: 'eth', digits: 8,
  places: 18, bits: 128, txid: /^0x(?!0{64}$)[0-9a-f]{64}$/i,
  cmd: 'wallet_eth_holding', quote: 'wallet_eth_send_quote', send: 'wallet_eth_send' });
const renderSolHolding = coinHolding({ id: 'sol', coin: 'SOL', name: 'SOL', chain: 'Solana', key: 'sol', arg: 'sol', digits: 9,
  places: 9, txid: /^(?!1+$)[1-9A-HJ-NP-Za-km-z]{64,88}$/,
  cmd: 'wallet_sol_holding', quote: 'wallet_sol_send_quote', send: 'wallet_sol_send' });
const renderZecHolding = coinHolding({ id: 'zec', coin: 'ZEC', name: 'Zcash', chain: 'Zcash', key: 'zec', arg: 'zec', digits: 8,
  places: 8, txid: /^(?!0{64}$)[0-9a-f]{64}$/i,
  cmd: 'wallet_zec_holding', quote: 'wallet_zec_send_quote', send: 'wallet_zec_send' });
{ const w = document.getElementById('zecSwap'); if (w) w.addEventListener('click', () => { renderZecHolding(true).then(() => coinSwapForm({ id: 'zec', coin: 'ZEC', chain: 'Zcash', key: 'zec', digits: 8, quote: 'wallet_zec_swap_quote', swap: 'wallet_zec_swap', render: renderZecHolding })); }); }
{ const r = document.getElementById('btnXmrReceive'); if (r) r.addEventListener('click', () => { xmrReceive(); }); }
{ const s = document.getElementById('btnXmrSend'); if (s) s.addEventListener('click', () => { renderXmrHolding(true).then(xmrSendForm); }); }
// Price the actual debit once, in satoshis. Change returns to the wallet.
function bitcoinSpendTerms(q, sats, price) {
  if (q?.send_sats !== sats || !Number.isSafeInteger(q.fee_sats) || q.fee_sats <= 0 ||
      !Number.isSafeInteger(q.change_sats) || q.change_sats < 0 ||
      !Number.isSafeInteger(q.fee_rate_sat_vb) || q.fee_rate_sat_vb <= 0 ||
      !Number.isSafeInteger(sats + q.change_sats + q.fee_sats)) {
    throw new Error('Cannot verify the Bitcoin amount, fee or change. Nothing was sent.');
  }
  const showBtc = n => (n / 1e8).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' BTC';
  const dollars = n => Number.isFinite(price) && price > 0 ? price * n / 1e8 : null;
  return { total: sats + q.fee_sats, showBtc, dollars };
}
async function btcSendGo() {
  const dest = document.getElementById('btcSendTo'), input = document.getElementById('btcSendAmt');
  const st = document.getElementById('btcSendStatus'), btn = document.getElementById('btcSendGo');
  if (btn.disabled) return;
  const to = dest.value.trim(), text = input.value, sats = paymentUnits(text), btc = Number(text);
  const network = state.net, revision = _paymentRevision, view = state.view;
  const current = () => btn.isConnected && state.net === network && state.view === view &&
    revision === _paymentRevision && dest.value.trim() === to && input.value === text;
  const error = message => { st.className = 'send-status err'; st.textContent = message; };
  const changed = 'Bitcoin payment details changed. Review them again. Nothing was sent.';
  const uncertain = 'Bitcoin payment status uncertain. Check your history before sending again.';
  if (!to || sats === null) return error('Enter a Bitcoin address and a positive whole number of satoshis in BTC.');
  btn.disabled = true;
  st.className = 'send-status';
  st.textContent = 'Checking the Bitcoin network fee…';
  let submitted = false;
  try {
    const q = await walletCore('wallet_btc_send_quote', { to, btc });
    if (!current()) return error(changed);
    const { total, showBtc, dollars } = bitcoinSpendTerms(q, sats, q?.usd_per_btc);
    const shown = showBtc(sats);
    st.textContent = '';
    const approved = await confirmCost({ title: 'Send ' + shown, confirmLabel: 'Send',
      lines: [{ label: 'You send', usd: dollars(sats), cost: true, detail: shown + ' to ' + to + ' on Bitcoin' },
        { label: 'Bitcoin network fee', usd: dollars(q.fee_sats), cost: true,
          detail: q.fee_sats.toLocaleString() + ' sats at ' + q.fee_rate_sat_vb + ' sat/vB. Change to this wallet is ' + q.change_sats.toLocaleString() + ' sats.' },
        { label: 'Total spent', usd: dollars(total), cost: true, detail: showBtc(total) + ' including the fee' }],
      warning: 'A Bitcoin transfer cannot be undone. Check the address before sending.' });
    if (!approved) return;
    if (!current()) return error(changed);
    st.textContent = 'Signing and submitting the Bitcoin payment…';
    submitted = true;
    const r = await walletCore('wallet_btc_send', { to, btc, send_sats: sats, fee_sats: q.fee_sats, change_sats: q.change_sats });
    if (r?.verdict !== 'PUBLISHED' || r.sent_sats !== sats || r.fee_sats !== q.fee_sats || r.change_sats !== q.change_sats ||
        typeof r.txid !== 'string' || !/^[a-f0-9]{64}$/i.test(r.txid) || /^0+$/.test(r.txid)) return error(uncertain);
    st.textContent = shown + ' submitted on Bitcoin · confirmation pending · ' + r.txid.slice(0, 16) + '…';
    setTimeout(() => renderBtcHolding(true), 1500);
  } catch (e) {
    error(submitted ? uncertain : 'Could not quote the Bitcoin payment. ' + String(e?.message || e));
  } finally { btn.disabled = false; }
}
{ const r = document.getElementById('btnBtcReceive'); if (r) r.addEventListener('click', () => { btcReceive(); }); }
{ const s = document.getElementById('btnBtcSend'); if (s) s.addEventListener('click', () => { renderBtcHolding(true).then(btcSendForm); }); }

async function renderBalance() {
  renderBtcHolding(false);
  renderXmrHolding(false);
  try { renderEthHolding(false); renderSolHolding(false); renderZecHolding(false); } catch (_) { /* declared later in this file: the first balance render may run before it */ }
  // SAT's symbol must be known before the "also holding" line renders; load it once, retry on failure.
  if (!window.__SAT_STATUS_LOADED) {
    window.__SAT_STATUS_LOADED = true;
    loadSatStatus().then(() => renderBalanceLater()).catch(() => { window.__SAT_STATUS_LOADED = false; });
  }
  return renderUsdBalance();
}

// One verified snapshot drives Home and Pay. Pay only shows spendable
// cash. Home also itemizes change that is still confirming.
async function renderUsdBalance({ refreshOwner = false } = {}) {
  const session = state.holdings;
  if (state.openingWallet && !session) return;
  if (refreshOwner && holdingCurrent(session)) session.ownerDue = true;
  const read = ++_balanceRead;
  const cardBalance = document.getElementById('dcBal');
  const el = document.getElementById('homeBalance');
  const sub = document.getElementById('homeBalanceSub');
  const uncertain = message => {
    paintSendAvailable(null);
    paintSendGate(null);
    if (cardBalance) cardBalance.textContent = '—';
    el.textContent = '—';
    sub.textContent = '';
    const warning = document.createElement('span');
    warning.className = 'bal-pending';
    warning.textContent = message;
    sub.appendChild(warning);
    setTotalPart('usdm', null, true);
  };
  const t0 = performance.now();
  try {
    const b = await balanceWithPotReceipt();
    if (read < _balancePaint) return;
    _balancePaint = read;
    if (!verifiedHomeRead(b)) {
      uncertain('Checking USDm balance. Wait for confirmation before accepting a payment.');
      return { read, balance: b };
    }
    paintSendGate(b);
    const ms = Math.round(performance.now() - t0); // press→backend-read wall-clock; the paint is synchronous after
    if (cardBalance) cardBalance.textContent = cashBalanceText(b.atomic);
    // PENDING-MINT (user 2026-07-11): USDm from a Buy whose BTC/XMR deposit is SEEN on-chain (has confirmations)
    // but not yet minted shows as PENDING — visible in the balance yet NOT spendable (Send gates on `usdm`, the
    // confirmed amount only). `pending_usdm` comes straight from the backend (deposit_detected/minting status), so
    // the pending line is keyed on REAL deposit confirmations, not on swap creation. The instant the deposit
    // confirms, the mint note lands in `usdm` and pending drops to 0 → the amount settles into the spendable total
    // automatically. One backend call (no extra swap_history fetch) keeps the render sub-1s.
    const pending = b.pending_atomic;
    // CHANGE IN FLIGHT (owner 2026-09-21): right after a send the input note has left the spendable set while
    // the change note has not landed yet. The backend reports that change as `pending_change_usdm`; the headline
    // shows spendable + change in flight, so a send of 0.50 from 25.00 reads 24.50 at once and never 0. Send
    // still gates on `usdm` (the spendable figure) exactly as before.
    const pendingChange = b.pending_change_atomic;
    const headline = BigInt(b.atomic) + BigInt(pendingChange);
    el.textContent = cashBalanceText(headline);
    // Only the approximate portfolio total is priced as a floating-point value.
    setTotalPart('usdm', Number(potDecimal(headline)), true);
    // ⛔⛔⛔ EVERY ASSET THIS WALLET HOLDS MUST BE VISIBLE. The headline figure is USDm ONLY — the backend
    // stopped summing across assets, because at the atomic level a wrapped note and a USDm note are the
    // same integer and a combined total is units of nothing. That fix makes the headline honest, but on
    // its own it would make a user's OTHER holdings INVISIBLE, and on this project losing the VIEW of
    // funds IS fund loss. So render every non-USDm asset the backend reports beside it: shown as held,
    // never folded into the USDm number, never silently dropped.
    // ⭐ ONE ROW FOR EACH (user 2026-11-10: "nfts and tokens must show up in your wallet when held, dissapear when not
    // held"). The list IS the wallet's own spendable notes as the core just read them: an asset is drawn while it is
    // held and is absent from the next drawing once it is not; nothing here remembers a holding. The one-line summary
    // beside the balance stays as the count, so a holding is never out of sight even with the list scrolled away.
    const heldN = renderHeldAssets(b);
    syncSendAssets(b);
    paintSendAvailable(b);
    const otherLine = heldN ? ` · ${heldN} other asset${heldN === 1 ? '' : 's'} below` : '';
    // Spendable is not final: money that arrived a moment ago can be spent now, and the chain finishes settling it within minutes.
    const settling = b.settling_atomic;
    const details = ['<span class="bal-final">' + escapeHtml(cashBalanceText(b.final_atomic)) + ' USDm final</span>'];
    if (!settling && !pending && !pendingChange) details.push('live');
    if (settling) details.push('<span class="bal-pending" title="You can spend this now. Wait for it to finish settling before handing over goods for it.">' +
      escapeHtml(cashBalanceText(settling)) + ' still settling</span>');
    if (pending) details.push('<span class="bal-pending">+' + escapeHtml(cashBalanceText(pending)) +
      ' pending</span> · confirming deposit (not yet spendable)');
    if (pendingChange) details.push('<span class="bal-pending">' + escapeHtml(cashBalanceText(pendingChange)) +
      ' change confirming</span> · ' + escapeHtml(cashBalanceText(b.atomic)) + ' spendable now');
    sub.innerHTML = details.join(' · ') + ' · scanned ' + Number(b.scanned_notes ?? 0) + ' notes in ' + ms + 'ms' + otherLine;
    // ARRIVING (speed lane 2026-11-10): a payment to this wallet that has reached the network and passed the node's own
    // checks, before any block has settled it. Shown seconds after it is sent, never added to the balance, and it
    // cannot be spent yet. Read after the balance has painted, so it never delays the headline; a failed read shows nothing.
    walletCore('wallet_incoming').then((inc) => {
      if (read !== _balancePaint) return;
      const old = document.getElementById('homeArriving');
      if (old) old.remove();
      // Only the exact USDm subtotal belongs on this line. Older replies
      // carry a rounded estimate and a total that can include other assets.
      if (!confirmedWalletRead(inc)) return;
      const arriving = readAtomic128(inc.usdm_atomic);
      const total = readAtomic128(inc.atomic);
      if (arriving && total !== null && arriving <= total &&
          Number.isInteger(inc.locked_bp) && inc.locked_bp >= 0 && inc.locked_bp <= 10000) {
        const s = document.createElement('span');
        s.id = 'homeArriving';
        s.className = 'bal-pending';
        // LOCKED (speed lane 2026-11-10): the share of validator stake that has signed "no other spend of these notes".
        // ⛔ It is shown as a share and never as "final": the chain does not yet refuse a second spend because of it.
        const lockedPct = Math.floor(inc.locked_bp / 100);
        s.title = 'This payment has reached the network and is being settled. It is not part of your balance yet and cannot be spent yet.'
          + (lockedPct > 0 ? ' Validators holding ' + lockedPct + '% of the stake have signed that they will accept no other spend of these notes.' : '');
        s.textContent = ' · ' + cashBalanceText(arriving) + ' USDm arriving, not spendable yet'
          + (lockedPct > 0 ? ' (' + lockedPct + '% locked)' : '');
        sub.appendChild(s);
      }
    }).catch(() => {});
    // ⛔ A PAID ADDRESS IS NEVER SHOWN AGAIN (lane speed5-tests, 2026-12-11; pillar 8): the core moves its receive address once
    // detection finds a payment to it (`lib.rs` observed_locator_index), and detection runs AFTER the screen first asked. MEASURED
    // (ecosystem run of 3c54789b7, ui-live-restore): a restored wallet handed out index 0 before its first scan, the scan then found
    // the payment to index 0, and the home screen kept showing the paid address ("REUSED"). Every balance read re-asks the ONE
    // decider (`wallet_address`) and redraws only when it moved.
    return { read, balance: b };
  } catch (e) {
    if (read < _balancePaint) return;
    _balancePaint = read;
    uncertain(e?.notInApp ? 'Open the MoneroUSD app to read your balance.' : 'Balance unavailable. Wait for verification.');
  } finally {
    // Each current scan still rechecks the receive address. Pay can reuse
    // that response for the card. Cash reviews never wait for a name lookup.
    if (read === _balancePaint && holdingCurrent(session)) {
      const updated = loadReceive(true).catch(() => {});
      if (refreshOwner) await updated;
    }
  }
}

// Per-view loaders — each reads LIVE from the backend on entry, so the pane is a live mirror.
// Payment recovery is local. It may be available while node history is offline.
// A recorded prefix is neither a new debit nor evidence of recipient finality.
const validPaymentAmount = n => typeof n === 'string' && /^[1-9]\d{0,19}$/.test(n) && BigInt(n) <= 0xffffffffffffffffn;
function paymentAdmission(p, principal, reviewedFee) {
  if (!validPaymentAmount(principal) || !validPaymentAmount(reviewedFee) || !validPaymentAmount(p?.atomic) || !validPaymentAmount(p?.fee_atomic) ||
      !Number.isSafeInteger(p?.pieces) || p.pieces < 1) return null;
  const unit = BigInt(Math.round(NETWORK_FEE_USD * 1e8));
  const fee = BigInt(p.pieces) * unit;
  if (BigInt(p.atomic) < BigInt(p.pieces) || BigInt(p.atomic) > BigInt(principal) ||
      fee !== BigInt(p.fee_atomic) || fee > BigInt(reviewedFee) || BigInt(reviewedFee) % unit) return null;
  // A final saved admission must exhaust both the principal and the
  // reviewed input count. Neither a prefix nor a full admission is FINAL.
  if ((p.atomic === principal) !== (fee === BigInt(reviewedFee))) return null;
  const full = p.atomic === principal;
  const total = (full ? '' : 'at least ') + '$' + potDecimal(p.atomic) +
    ' with $' + potDecimal(p.fee_atomic) + ' in network fees.';
  return {full, total};
}
function interruptedPaymentText(p, principal, reviewedFee) {
  const saved = paymentAdmission(p, principal, reviewedFee);
  return saved ? 'Payment interrupted. The node accepted ' + saved.total + ' Recipient finality is unknown.'
    : 'Payment interrupted. The outcome is unknown.';
}
const checkRecipient = 'Do not resend until you check Activity and confirm with the recipient.';

// Local messages never add to the balance or count as activity history.
// Only a complete, matching admission can document a local submission.
function localPaymentText(row) {
  if (row.state === 'interrupted') return interruptedPaymentText(row.admitted, row.atomic, row.max_fee_atomic);
  if (row.state === 'failed') return 'This device reported a send error. The outcome is unknown.';
  if (row.state === 'queued') return 'Payment queued. The wallet can send it automatically.';
  const saved = paymentAdmission(row.admitted, row.atomic, row.max_fee_atomic);
  if (row.state === 'sending') {
    return 'Sending. The wallet can continue automatically.' +
      (saved ? ' The node accepted ' + saved.total + ' Recipient finality is unknown.' : '');
  }
  if (row.state === 'sent' && saved?.full) return 'Submitted on this device. The node accepted ' +
      saved.total + ' Recipient finality is unknown.';
  return 'No matching submission receipt on this device. The outcome is unknown.';
}
function recoveryRow(row) {
  const exact = validPaymentAmount(row?.atomic);
  const amount = exact ? 'Requested $' + potDecimal(row.atomic) : 'Requested amount unknown';
  const recipient = typeof row?.to === 'string' && row.to ? ' to ' + row.to : '';
  const time = Number.isSafeInteger(row?.at_ms) && row.at_ms > 0 && row.at_ms <= 8640000000000000
    ? ' · ' + new Date(row.at_ms).toLocaleString() : '';
  const message = localPaymentText(row);
  return '<div class="payment-recovery"><strong>' + escapeHtml(amount + recipient + time) + '</strong>' +
    '<span>' + escapeHtml(message + ' ' + checkRecipient) + '</span></div>';
}

// Object identity separates successive opens, even of the same wallet.
// Closing a session also dismisses its payment dialogs synchronously.
let _activitySession = new AbortController(), _activityRead = 0;
const _activityReads = new WeakMap();
function activityRead(box) {
  const session = _activitySession, network = state.net;
  // Track the last reply displayed for each box. A slow peer may take longer
  // than the refresh interval while the local payment queue is already fresh.
  const request = ++_activityRead;
  return () => {
    if (session !== _activitySession || network !== state.net || request < (_activityReads.get(box) || 0)) return false;
    _activityReads.set(box, request);
    return true;
  };
}

async function loadPaymentNotices(id, preview) {
  const box = document.getElementById(id);
  if (!box) return;
  const current = activityRead(box);
  try {
    const r = await walletCore('wallet_queued_sends', { recovery_only: true });
    if (!current()) return;
    const group = (key, states) => Array.isArray(r?.[key]) &&
      r[key].every(row => walletReplyOk(row) && states.includes(row.state));
    if (!walletReplyOk(r) || !group('recovery', ['interrupted']) ||
        !group('active', ['queued','sending']) || !group('recent', ['sent','failed'])) {
      throw Error('Inconsistent payment summary');
    }
    const rows = preview ? [...r.active.slice(0,1), ...r.recovery.slice(0,1)] : [...r.active, ...r.recovery];
    const markup = rows.map(recoveryRow);
    if (!preview && r.recent.length) {
      markup.push('<details class="local-payments"><summary>Recent payment requests on this device</summary>' +
        '<p>These local records can also appear in your activity. Confirm receipt with the recipient.</p>' +
        r.recent.map(recoveryRow).join('') + '</details>');
    }
    setRowsOrEmpty(box, markup, '');
  } catch (_) {
    if (current()) setRowsOrEmpty(box, [], '<div class="payment-recovery">Payment recovery unavailable. Check with the recipient before repeating a payment.</div>');
  }
}

async function loadTimeline(listId, recoveryId, preview) {
  const list = document.getElementById(listId);
  if (!list) return;
  const current = activityRead(list);
  const notices = loadPaymentNotices(recoveryId, preview);
  try {
    const r = await walletCore('wallet_activity');
    if (!current()) return;
    if (!Array.isArray(r?.activity)) throw Error('Missing payment history');
    noteSatRewards(r);
    const items = preview ? r.activity.slice(0, 4) : r.activity;
    setRowsOrEmpty(list, items.map(activityRowHtml), '<div class="activity-empty">No chain activity to show.</div>');
  } catch (e) {
    if (current()) setRowsOrEmpty(list, [], '<div class="activity-empty">' + (e?.notInApp
      ? 'Open the MoneroUSD app to see activity.' : 'Activity unavailable.') + '</div>');
  }
  await notices;
}

function loadWallet(background = false) {
  if (background === true) renderBalanceLater();
  else renderBalance();
  return loadTimeline('walletActivityPeek', 'walletRecovery', true);
}
// One reply supplies Receive, Pay and the merchant label together. A lost
// name must disappear everywhere, including hidden text and copy targets.
function showWalletIdentity(name, canClaim) {
  const el = id => document.getElementById(id);
  const address = el('btnCopyAddr').disabled ? '' : el('homeAddress').textContent;
  state.myUsername = name;
  el('recvName').hidden = !name;
  el('recvUsername').textContent = name ? '@' + name : '';
  el('recvClaimName').hidden = !!name || !canClaim;
  el('myUsernameBox').style.display = name ? 'inline' : 'none';
  el('myUsernameBox').textContent = name ? '✓ @' + name + ' · yours' : '';
  el('dcHolder').textContent = name ? '@' + name : address ? address.slice(0, 6) + '…' + address.slice(-4) : '@—';
}

async function loadReceive(onlyIfMoved) {
  const session = state.holdings;
  if (!holdingCurrent(session)) return;
  // A newer address read can overtake the explicit one. Keep the ownership
  // refresh due until a current response is available, even for the same address.
  if (!onlyIfMoved) session.ownerDue = true;
  const request = session.receive = (session.receive || 0) + 1;
  const current = () => holdingCurrent(session) && session.receive === request;
  const box = document.getElementById('homeAddress');
  const qrBox = document.getElementById('recvQr');
  const copy = document.getElementById('btnCopyAddr');
  try {
    const a = await walletCore('wallet_address');
    if (!current()) return;
    const addr = typeof a?.address === 'string' && a.address.trim() ? a.address : '';
    const moved = !addr || copy.disabled || box.textContent !== addr;
    if (onlyIfMoved && !moved && !session.ownerDue) return;
    if (moved || !onlyIfMoved) {
      box.textContent = addr || '—';
      copy.disabled = !addr;
      qrBox?.replaceChildren();
      if (addr && qrBox) {
        walletCore('wallet_qr_svg', { data: addr })
          .then(svg => {
            if (holdingCurrent(session) && !copy.disabled && box.textContent === addr) qrBox.innerHTML = sanitizeHtml(svg);
          }).catch(() => {});
      }
    }
  } catch (e) {
    if (!current()) return;
    copy.disabled = true;
    box.textContent = (e && e.notInApp) ? 'Open the MoneroUSD app to see your address.'
      : ('Address unavailable: ' + (e && (e.message || e)));
    qrBox?.replaceChildren();
  }
  // An unchanged background address check must not discard a pending name
  // lookup. A new ownership request or a wallet switch does supersede it.
  session.ownerDue = false;
  session.ownerRead = request;
  showWalletIdentity(null, false);
  let mine = null, inApp = true;
  try { mine = await walletCore('wallet_my_username'); } catch (e) { inApp = !e?.notInApp; }
  if (!holdingCurrent(session) || session.ownerRead !== request) return;
  const name = mine?.owned === true && typeof mine.name === 'string' && mine.name.trim() ? mine.name : null;
  showWalletIdentity(name, inApp);
}
document.getElementById('btnCopyUsername')?.addEventListener('click', async (e) => {
  const name = (document.getElementById('recvUsername') || {}).textContent || '';
  if (!name || name === '@—') return;
  const b = e.currentTarget;
  try { await navigator.clipboard.writeText(name); b.textContent = 'Copied'; } catch (_) { b.textContent = name; }
  setTimeout(() => { b.textContent = 'Copy'; }, 1600);
});
document.getElementById('recvClaimName')?.addEventListener('click', () => {
  switchView('send');
  if (window.mobileLayout) window.mobileLayout.open('send', 'Pay');
  setTimeout(() => { const box = document.getElementById('nameInput'); if (box) { box.scrollIntoView({ behavior: 'smooth', block: 'center' }); box.focus({ preventScroll: true }); } }, 350);
});
// A monotonically-rising token so creating a NEW charge cancels the previous charge's live monitor (no two
// checkouts polling at once — the latest charge owns the status line).
let _posToken = 0;
// POS (merchant checkout): build a `monerousd:` charge for an exact amount from the wallet's LIVE address, show +
// copy it, THEN live-monitor the chain for the incoming confidential note of that amount and flip to
// "✓ Payment received" the instant it lands. The scan key never leaves the wallet — wallet_await_payment reuses
// the local delta owned-note scan; each poll is a live read of the chain, not a one-shot.
let _posExpiryTimer = null;
// End the live charge = STOP the MoneroPay BLE advertiser. There is NO local same-device charge store: the buyer's
// tap must reach the charge over the REAL BLE radio (moneropay_ble_pay_nearby) or fail honestly — no fallback that
// could make a two-wallet test pass without the radio. Called on reset / expiry / paid.
function clearActiveCharge() {
  try { walletCore('moneropay_ble_stop_merchant').catch(() => {}); } catch (_) {}
}
// Return the POS panel to the amount-entry state (also stops any running monitor / countdown).
function posReset() {
  _posToken++; // supersede any running monitor
  if (state.posCharge || _posExpiryTimer) clearActiveCharge();
  state.posCharge = null;
  if (_posExpiryTimer) { clearInterval(_posExpiryTimer); _posExpiryTimer = null; }
  for (const id of ['posAmount','posMerchant','posFeeAmount','posExpiry','posStatus','posEntryError']) {
    document.getElementById(id).textContent = '';
  }
  document.getElementById('posEntryError').hidden = true;
  document.getElementById('posTap').classList.remove('paid');
  const entry = document.getElementById('posEntry');
  const term = document.getElementById('posTerminal');
  if (entry) entry.style.display = '';
  if (term) term.style.display = 'none';
}
// POS (merchant checkout) — our OWN private post-quantum TAP-TO-PAY: mint an ML-DSA-signed charge (amount +
// destination welded to the merchant's signature, single-use nonce, 120s expiry — see wallet_pos_charge +
// pos_charge_tamper_rejected), show the Apple-Pay-style terminal, and live-monitor the chain for the incoming
// confidential note. The scan key never leaves the wallet — wallet_await_payment reuses the local delta owned-note
// scan; each poll is a live read of the chain, not a one-shot.
function posAmountText(atomic) { return usdAtomicText(atomic).slice(1); }
// The merchant receives the gross charge. The weekly bill accrues the
// interface_fee rounded down to atomic units separately for each sale.
function posSaleTerms(atomic) {
  const gross = BigInt(atomic), fee = gross * 50n / 10000n;
  return { fee: usdAtomicText(fee), net: usdAtomicText(gross - fee) };
}
function livePosCharge(c) {
  return typeof c?.nonce === 'string' && /^[0-9a-f]{32}$/i.test(c.nonce) &&
    c.charge_id === c.nonce && typeof c.address === 'string' && !!c.address.trim() &&
    Number.isSafeInteger(c.amount_atomic) && c.amount_atomic > 0 &&
    Number.isSafeInteger(c.expiry_ms) && c.expiry_ms > Date.now();
}
async function doRequest() {
  const button = document.getElementById('btnRequest'), input = document.getElementById('reqAmount');
  if (button.disabled || state.openingWallet) return;
  const text = input.value, amount = paymentUnits(text);
  const error = document.getElementById('posEntryError');
  const invalid = message => { error.textContent = message; error.hidden = false; };
  posReset();
  if (!amount) return invalid('Enter a positive USDm amount with up to eight decimal places.');
  const entry = document.getElementById('posEntry');
  const term = document.getElementById('posTerminal');
  const status = document.getElementById('posStatus');
  const tap = document.getElementById('posTap');
  const expEl = document.getElementById('posExpiry');
  const token = _posToken;
  let charge;
  button.disabled = true;
  try {
    charge = await walletCore('wallet_pos_charge', { amount_usdm: Number(text) });
    if (token !== _posToken) return;
    if (input.value !== text) return invalid('The amount changed. Review it before charging.');
    if (!livePosCharge(charge) || charge.amount_atomic !== amount || charge.amount_usdm !== amount / 1e8) {
      throw new Error('The signed charge has expired or does not match the requested amount.');
    }
    // The live charge this terminal advertises — page state only (R7 F12: the headless flow reads it here; a buyer still
    // reaches it over the real BLE radio or not at all). Cleared when the terminal resets.
    state.posCharge = charge;
  } catch (e) {
    if (token !== _posToken) return;
    return invalid(e?.notInApp ? 'Open the MoneroUSD app to run the POS.' : 'Unavailable: ' + (e?.message || e));
  } finally { button.disabled = false; }
  // Show the tap-to-pay terminal.
  entry.style.display = 'none';
  term.style.display = '';
  if (tap) { tap.classList.remove('paid'); tap.style.display = ''; }
  // DB-319: the terminal shows the amount its charge SIGNED (derived from the signed atomic amount), and watches for
  // exactly that — the payer's wallet pays that same signed amount, never a separately typed or rounded number.
  const usd = posAmountText(charge.amount_atomic);
  document.getElementById('posAmount').textContent = usd;
  document.getElementById('posFeeAmount').textContent = 'Merchant fee ' + posSaleTerms(charge.amount_atomic).fee + ' · billed weekly';
  const mine = (state.myUsername ? ('@' + state.myUsername) : (charge.address ? (charge.address.slice(0, 10) + '…' + charge.address.slice(-6)) : '—'));
  document.getElementById('posMerchant').textContent = 'to ' + mine;
  if (status) { status.className = 'pos-status'; status.textContent = 'Waiting for tap…'; }
  const expiry = charge.expiry_ms;
  // MoneroPay: BROADCAST the charge over BLE so a nearby wallet can TAP to pay it — the merchant half of tap-to-pay,
  // engrained (pressing Charge advertises; zero setup). The charge is SEALED per-payer (ML-KEM session) before it
  // ever hits the air, so the radio only sees ciphertext. Stopped automatically when the charge clears/expires/pays.
  try { walletCore('moneropay_ble_start_merchant', { charge }).catch(() => {}); } catch (_) {}
  // Live expiry countdown — the charge is single-use and self-expires (no stale charge lingers).
  if (_posExpiryTimer) clearInterval(_posExpiryTimer);
  const tick = () => {
    if (token !== _posToken) { clearInterval(_posExpiryTimer); return; }
    const ms = expiry - Date.now();
    if (ms <= 0) {
      clearInterval(_posExpiryTimer);
      clearActiveCharge(); // an expired charge can no longer be tapped
      if (token === _posToken && status && !status.classList.contains('ok')) {
        status.className = 'pos-status err'; status.textContent = 'Charge expired — start a new one.';
        if (tap) tap.style.display = 'none';
        _posToken++; // supersede the settle-watch poll — an expired charge stops watching (single-use tap window)
      }
      if (expEl) expEl.textContent = '';
      return;
    }
    const s = Math.ceil(ms / 1000);
    if (expEl) expEl.textContent = 'expires in ' + Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
  };
  tick();
  _posExpiryTimer = setInterval(tick, 1000);
  const t0 = Date.now();
  // ⛔⛔ A-F284: a payment is complete only when FINAL. Once it is received or authorized the charge is consumed and the screen
  // says it is settling; "✓ Paid" waits for final, as the core answers it for the note that paid THIS charge (A-F309: never a
  // balance-wide figure — a note still confirming counts as neither spendable nor settling, so "nothing settling" read final)
  let settling = null;
  const poll = async () => {
    if (token !== _posToken) return; // a newer charge / cancel superseded this monitor
    try {
      // Only the wallet's watch for this signed reference can identify the payment.
      // Two customers can owe the same price at the same height.
      const r = await walletCore('wallet_await_charge', { nonce_hex: charge.nonce, amount_atomic: charge.amount_atomic });
      if (token !== _posToken) return;
      const exact = r?.paid === true && r.amount_atomic === charge.amount_atomic && r.received_atomic === charge.amount_atomic;
      if (exact || settling) {
        if (!settling) {
          if (_posExpiryTimer) { clearInterval(_posExpiryTimer); _posExpiryTimer = null; }
          clearActiveCharge(); // received — the single-use charge is consumed
          settling = { height: r.height };
          if (expEl) expEl.textContent = '';
        }
        if (r && r.height) settling.height = r.height;
        const final = exact && r.final === true && r.authorized === false;
        if (token !== _posToken) return;
        if (!final) {
          if (status) { status.className = 'pos-status'; status.textContent = 'Received · ' + usd + ' USDm · settling to final — hand over nothing yet'; }
          setTimeout(poll, 1000);
          return;
        }
        const secs = ((Date.now() - t0) / 1000).toFixed(1);
        if (tap) tap.classList.add('paid');
        if (status) {
          status.className = 'pos-status ok';
          status.textContent = '✓ Paid · ' + usd + ' USDm · final · ' + secs + 's' + (settling.height ? ' · block ' + Number(settling.height).toLocaleString() : '');
        }
        if (expEl) expEl.textContent = '';
        loadWallet(); // reflect the new balance the moment the charge settles
        return; // settled — stop polling
      }
    } catch (_) { /* keep waiting; a transient read never settles or fails the charge */ }
    setTimeout(poll, 1000);
  };
  setTimeout(poll, 1000);
}
// USDm Pay: claim a @username handle (ML-DSA signed by the spend key; the node binds it to H(pubkey), first-come).
async function doClaimName() {
  const st = document.getElementById('nameStatus');
  const name = (document.getElementById('nameInput').value || '').trim().replace(/^@+/, '');
  if (!name) { st.className = 'send-status err'; st.textContent = 'Enter a username.'; return; }
  // The chain keeps a name on every node for ever, so publishing one is paid for by its size: the price is the chain's
  // own, read from the wallet's core before anything is signed, and shown here in dollars with the yearly fee.
  let chain;
  try { chain = await walletCore('wallet_dir_price', { what: 'name', key: name, display: '', topic: '' }); }
  catch (e) { st.className = 'send-status err'; st.textContent = 'The price of publishing a name could not be read: ' + ((e && e.message) || e); return; }
  if (!(await confirmCost({ title: 'Claim @' + name, confirmLabel: 'Claim',
    lines: [appFeeLine('Username fee (yearly)', 10),
      { label: 'Chain fee to publish it', usd: Number(chain.usd), cost: true, detail: 'paid once, for the space the name takes on every node' },
      { label: 'Network fee', usd: Number(chain.network_fee_usd), cost: true }],
    warning: 'Your @' + name + ' is published to the chain and stands for this wallet in your shop links and your site. It cannot be made private again. If the name is already taken you are not charged. If someone else\'s claim for the same name lands in the same few seconds and wins, this fee is still spent and the name is theirs. Paying by name is not switched on yet.' }))) return;
  st.className = 'send-status'; st.textContent = 'Signing + claiming @' + name + '…';
  try {
    const r = await walletCore('wallet_register_username', { name: name });
    const yours = () => {
      st.className = 'send-status ok';
      st.textContent = '✓ @' + name + ' is yours. Your shop links and your site can carry it.';
      loadSend(); // refresh the Pay hub card holder + "You own @name" mirror (the username panel lives on Pay)
    };
    if (r && (r.result === 'REGISTERED' || r.result === 'UPDATED')) {
      yours();
    } else if (r && r.result === 'PENDING') {
      // The claim is on its way into a block. A name is yours when the chain says so, never before: the first claim
      // the chain orders wins, on every node alike. Ask this wallet's own node until it answers either way.
      st.className = 'send-status';
      st.textContent = 'Claim sent. @' + name + ' becomes yours when the chain confirms it, usually within a few minutes. You can keep using the wallet.';
      const mine = () => walletCore('wallet_my_username').then((m) => !!(m && (m.names || []).indexOf(name.toLowerCase()) >= 0), () => false);
      const taken = () => walletCore('wallet_resolve_username', { name: name }).then((v) => !!(v && v.address), () => false);
      const ask = async () => {
        if (await mine()) return yours();
        if (await taken()) {
          st.className = 'send-status err';
          st.textContent = '@' + name + ' was claimed by someone else first. You were not charged. Try another name.';
          return;
        }
        setTimeout(ask, 5000);
      };
      setTimeout(ask, 5000);
    } else {
      st.className = 'send-status err';
      st.textContent = '@' + name + ' is already claimed by another owner.';
    }
  } catch (e) {
    st.className = 'send-status err';
    st.textContent = 'Failed: ' + ((e && e.notInApp) ? 'open the MoneroUSD app.' : (e && (e.message || e)));
  }
}
function loadActivity() {
  return loadTimeline('activityList', 'activityRecovery', false);
}
// ⭐ §BR-3 17.5 layer 1 — THE REPAYMENT POT (shown only after a custody theft): buy the slashed SAT at the floor; the USDm paid is
// retired. One confirmation naming the dollars paid, the SAT received and the network fee.
// Keep pending outputs in this wallet session only. A later quote, cancellation
// or failed submission must never replace the receipt of an earlier purchase.
function potSession() { return {orders:[], current:null, serial:0, read:0, offer:0, painted:0, market:null}; }
let pot = potSession();
function resetPotOrders() {
  pot = potSession();
  for (const id of ['potAvail','potStatus','potTerms','potOrders']) document.getElementById(id).replaceChildren();
  document.getElementById('potStatus').className = 'send-status';
  document.getElementById('potAmount').value = '';
  document.getElementById('btnPotBuy').disabled = false;
  document.getElementById('potCard').classList.add('hidden');
  renderPotOrders();
}
function renderPotOrders() {
  const previous = document.getElementById('potOrders'), current = document.getElementById('potTerms');
  previous.replaceChildren();
  current.textContent = '';
  current.hidden = !pot.current;
  for (const order of pot.orders) {
    const text = !order.receipt ? 'Purchase status uncertain · ' + order.sat +
      ' SAT requested. Do not repeat this purchase until you check your balances and Activity.'
      : order.final ? 'Received ' + order.sat + ' SAT · payment and change verified · final.'
      : 'Sent to custody · ' + order.sat + ' SAT · confirmation pending.';
    if (order === pot.current) {
      const status = document.getElementById('potStatus');
      status.className = order.receipt ? 'send-status' : 'send-status err';
      status.textContent = text;
      current.textContent = order.terms;
    } else {
      const row = document.createElement('div'), terms = document.createElement('div');
      if (!order.receipt) row.className = 'send-status err';
      row.textContent = text;
      terms.className = 'card-note';
      terms.textContent = order.terms;
      row.append(terms);
      previous.append(row);
    }
  }
  previous.hidden = !previous.childElementCount;
  if (pot.orders.length) document.getElementById('potCard').classList.remove('hidden');
}
function potPurchaseReceipt(q, r) {
  const note = s => typeof s === 'string' && /^(?!0{64}$)[a-f0-9]{64}$/.test(s);
  if (!confirmedWalletRead(r) || r.relayed !== true ||
      ['spend_atomic','sat_atomic','fee_atomic','floor','input_atomic','change_atomic'].some(k => r[k] !== q[k]) ||
      !note(r.sat_cm) || (r.change_atomic === '0' ? r.change_cm !== null :
        !note(r.change_cm) || r.change_cm === r.sat_cm)) return null;
  const {sat_cm, sat_atomic, change_cm, change_atomic} = r;
  // A single output cannot serve as the credit or change for two orders.
  if (pot.orders.some(o => o.receipt && [o.receipt.sat_cm,o.receipt.change_cm].some(cm =>
    cm && (cm === sat_cm || cm === change_cm)))) return null;
  return {sat_cm,sat_atomic,change_cm,change_atomic};
}
function trackPotPurchase(q, reply) {
  // Unknown submissions keep their reviewed terms only. They cannot supply
  // outputs, consume receipt numbers, or be marked final by a balance read.
  const receipt = potPurchaseReceipt(q, reply);
  const terms = (receipt ? 'Purchase ' + (++pot.serial) + ' · ' : 'Reviewed ') +
    potDecimal(q.spend_atomic) + ' USDm + ' + usdAtomicText(q.fee_atomic) + ' fee · ' +
    (receipt ? 'Change ' : 'Expected change ') + potDecimal(q.change_atomic) + ' USDm' +
    ' · Total $' + potDecimal(BigInt(q.spend_atomic) + BigInt(q.fee_atomic)) +
    ' · Floor ' + usdAtomicText(BigInt(q.floor) * 100n) + ' per SAT';
  pot.current = {receipt, terms, sat:potDecimal(q.sat_atomic), checked:++pot.read, final:false};
  pot.orders.unshift(pot.current);
  if (!receipt) {
    let warnings = 0;
    pot.orders = pot.orders.filter(o => o.receipt || ++warnings <= 8);
  }
  renderPotOrders();
  return !!receipt;
}
// Reuse the balance requests already made by Home and Earn. Rotate unresolved
// purchases so a delayed fill cannot prevent checking another one. The native
// wallet verifies the exact pair of selectable final notes for this request.
async function balanceWithPotReceipt() {
  const session = pot;
  const order = session.orders.reduce((oldest, item) =>
    item.receipt && !item.final && (!oldest || item.checked < oldest.checked) ? item : oldest, null);
  if (!order) return walletCore('wallet_balance');
  const read = ++session.read;
  order.checked = read;
  const b = await walletCore('wallet_balance', {pot_receipt:order.receipt});
  if (session !== pot || order.checked !== read || order.final || !verifiedHomeRead(b) ||
      b.pot_outputs_final !== true || !bondUnits(b.spendable_sat_atomic) ||
      BigInt(b.spendable_sat_atomic) < BigInt(order.receipt.sat_atomic) ||
      BigInt(b.final_atomic) < BigInt(order.receipt.change_atomic)) return b;
  order.final = true;
  // Keep every open order and the eight most recently placed completed
  // purchases for display. No receipt or identifier is stored on disk.
  let completed = 0;
  session.orders = session.orders.filter(o => !o.final || ++completed <= 8);
  renderPotOrders();
  if (state.view === 'earn') earnRecompute();
  return b;
}
function walletReplyOk(p) {
  return !!p && !Object.hasOwn(p,'error') && (!Object.hasOwn(p,'ok') || p.ok === true);
}
// These synchronous wallet replies do not have a queue or a pending
// status. A successful read alone says nothing about payment finality.
function confirmedWalletRead(p) {
  return walletReplyOk(p) && !Object.hasOwn(p,'reason') &&
    (!Object.hasOwn(p,'verdict_reason') || p.verdict_reason === '') &&
    (!Object.hasOwn(p,'status') || p.status === 'OK') && (!Object.hasOwn(p,'queued') || p.queued === false);
}
function potOfferText(p) {
  if (!confirmedWalletRead(p) || p.scale !== 1000000 || !validPaymentAmount(p.pot_sat_atomic) ||
      p.fee_atomic !== String(paymentUnits(String(NETWORK_FEE_USD))) ||
      typeof p.floor !== 'string' || !/^[1-9]\d{0,38}$/.test(p.floor) || BigInt(p.floor) >= (1n << 128n)) return '';
  const [whole, fraction] = potDecimal(p.pot_sat_atomic).split('.');
  const stock = BigInt(whole).toLocaleString('en-US') + (fraction ? '.' + fraction : '');
  return 'Pot: ' + stock + ' SAT at ' + usdAtomicText(BigInt(p.floor) * 100n) + ' each · ' +
    usdAtomicText(p.fee_atomic) + ' network fee';
}
function paintPotOffer(read, p, offer) {
  if (read < pot.painted) return;
  pot.painted = read;
  pot.market = offer ? {floor:p.floor, fee:p.fee_atomic, available:BigInt(p.pot_sat_atomic)} : null;
  document.getElementById('potAvail').textContent = offer || 'No verified repayment offer.';
  document.getElementById('potCard').classList.toggle('hidden',
    !offer && !pot.orders.length && !document.getElementById('potStatus').textContent);
}
async function refreshPot() {
  const card = document.getElementById('potCard');
  const session = pot, read = ++session.offer;
  const p = await walletCore('wallet_repayment_pot').catch(() => null);
  if (!card || session !== pot || read !== session.offer) return;
  paintPotOffer(read, p, potOfferText(p));
}
function atomicDecimal(units, places) {
  if (places === 0) return String(units);
  const digits = String(units).padStart(places + 1, '0');
  return (digits.slice(0, -places) + '.' + digits.slice(-places)).replace(/0+$/, '').replace(/\.$/, '');
}
function potDecimal(units) { return atomicDecimal(units, 8); }
function usdAtomicText(units) {
  const [whole, fraction = ''] = potDecimal(units).split('.');
  return '$' + BigInt(whole).toLocaleString('en-US') + '.' + fraction.padEnd(2, '0');
}
async function doPotBuy() {
  const st = document.getElementById('potStatus'), btn = document.getElementById('btnPotBuy');
  if (btn.disabled || state.openingWallet) return;
  const tracker = pot;
  tracker.current = null;
  renderPotOrders();
  const input = document.getElementById('potAmount'), text = input.value;
  const revision = _paymentRevision, network = state.net, view = state.view;
  const current = () => !state.openingWallet && input.isConnected && input.value === text && network === state.net &&
    revision === _paymentRevision && view === state.view;
  const error = message => {
    if (tracker !== pot) return;
    document.getElementById('potCard').classList.remove('hidden');
    st.className = 'send-status err'; st.textContent = message;
  };
  const d = paymentDecimal(text), zeros = d && 8 + d.power;
  if (!d || zeros < 0 || d.significant.length + zeros > 20) return error('Enter a positive USDm amount with up to eight decimal places.');
  const spend = d.significant + '0'.repeat(zeros);
  if (!validPaymentAmount(spend)) return error('The amount is out of range.');
  const changed = 'The purchase changed. Review it again. Nothing was submitted.';
  const session = state.holdings;
  let submitted = false;
  btn.disabled = true;
  st.className = 'send-status';
  st.textContent = 'Checking the repayment floor and network fee…';
  try {
    const read = ++tracker.offer;
    const q = await walletCore('wallet_repayment_pot', { spend_atomic: spend });
    if (tracker !== pot || session !== state.holdings) return;
    if (!current()) return error(changed);
    // The floor is in millionths of a dollar per SAT. The fill rounds down
    // to whole atomic units, so its value can differ from the amount retired.
    const offer = potOfferText(q);
    if (!offer || q.spend_atomic !== spend || !validPaymentAmount(q.sat_atomic) ||
        BigInt(q.sat_atomic) > BigInt(q.pot_sat_atomic) ||
        BigInt(q.sat_atomic) !== BigInt(spend) * 1000000n / BigInt(q.floor)) return error('Cannot verify the purchase terms. Nothing was submitted.');
    const total = BigInt(spend) + BigInt(q.fee_atomic);
    if (!validPaymentAmount(String(total))) return error('The purchase and fee exceed the amount range.');
    if (!validPaymentAmount(q.input_atomic) || !bondUnits(q.change_atomic) ||
        BigInt(q.input_atomic) !== total + BigInt(q.change_atomic))
      return error('Cannot verify the payment and change. Nothing was submitted.');
    // A newer offer can arrive while reading the quote or during review.
    // Only a changed price, cost or unavailable fill invalidates consent.
    paintPotOffer(read, q, offer);
    const covered = () => tracker.market?.floor === q.floor && tracker.market.fee === q.fee_atomic &&
      tracker.market.available >= BigInt(q.sat_atomic);
    if (!covered()) return error(changed);
    const sat = potDecimal(q.sat_atomic);
    st.textContent = '';
    const approved = await confirmCost({ title: 'Buy SAT from the repayment pot?', confirmLabel: 'Buy SAT', trade:true,
      lines: [{ label: 'You pay', usdAtomic: spend, detail: potDecimal(spend) + ' USDm, retired from the supply' },
        { label: 'Floor per SAT', usdAtomic: String(BigInt(q.floor) * 100n), exact: true,
          detail: 'You receive ' + sat + ' SAT at the floor price, rounded down to whole atomic units' },
        { label: 'Network fee', usdAtomic: q.fee_atomic },
        { label: 'Total', usdAtomic: String(total),
          detail: 'From a ' + potDecimal(q.input_atomic) + ' USDm note · ' + potDecimal(q.change_atomic) + ' USDm change' }],
      warning: 'A confirmed purchase permanently retires the USDm you pay. A relay alone does not confirm your purchase.' });
    if (!approved) return;
    if (tracker !== pot || session !== state.holdings) return;
    if (!current() || !covered()) return error(changed);
    st.textContent = 'Submitting the purchase…';
    // Retire exactly this draft before the command can lose its reply.
    // Do not clear anything the buyer types while the wallet is working.
    submitted = true;
    input.value = '';
    const r = await walletCore('wallet_pot_buy', { spend_atomic: spend, sat_atomic: q.sat_atomic,
      fee_atomic: q.fee_atomic, floor: q.floor, input_atomic: q.input_atomic, change_atomic: q.change_atomic }).catch(() => null);
    if (tracker !== pot || session !== state.holdings) return;
    if (!trackPotPurchase(q, r)) return;
    refreshPot();
    renderBalanceLater();
  } catch (e) {
    if (tracker !== pot || session !== state.holdings) return;
    if (submitted) error('Purchase status uncertain. Do not repeat this purchase until you check your balances and Activity.');
    else error('Cannot quote this purchase. ' + String(e?.message || e));
  } finally { if (tracker === pot) btn.disabled = false; }
}
(function wirePot() {
  const b = document.getElementById('btnPotBuy');
  if (b && !b._wired) { b._wired = true; b.addEventListener('click', doPotBuy); }
})();

// ⭐⭐ E1b — THE TOKEN POOLS ON THE EARN PAGE: every IonSwap pool this wallet's node holds, its size in dollars (USDm ≈ $1) and this
// wallet's own share; Add brings USDm and the token at the pool's price, Remove hands the shares back for both — each through the
// shared pool dialog in the first person (`_dappProviderCall(…, { own: true })`), never a second copy of it.
async function renderTokenPools() {
  const box = document.getElementById('lpTokenPools'); if (!box) return;
  let r;
  try { r = await walletCore('dapp_provider_ion_pools', { q: '', skip: 0, max: 20 }); }
  catch (e) { box.innerHTML = '<div class="settings-empty">' + escapeHtml(String((e && e.message) || e)) + '</div>'; return; }
  const pools = (r && r.pools) || [];
  if (!pools.length) { box.innerHTML = '<div class="settings-empty">No token pools on this chain yet. A pool opens when a token\'s creator adds its first liquidity (IonSwap).</div>'; return; }
  box.replaceChildren(...pools.map((p) => {
    const row = document.createElement('div'); row.className = 'settings-row lp-row';
    const usd = Number(p.liquidity_usdm_atomic || (Number(p.usdm_atomic || 0) * 2)) / 1e8;
    const curve = p.kind === 'curve';
    row.innerHTML = '<div class="lp-main"><div class="lp-sym">' + escapeHtml(String(p.symbol || 'token')) + ' / USDm</div>' +
      '<div class="lp-sub">' + (curve ? 'On its launch curve — liquidity opens when it graduates' : 'Pool ≈ ' + usdText(usd) + ' · ' + (Number((p.fee || {}).pool_bps || 20) / 100).toFixed(2) + '% of every trade to providers') + '</div>' +
      '<div class="lp-sub" data-mine></div></div>' +
      (curve ? '' : '<div class="lp-acts"><button class="chip chip-primary" data-add>Add</button><button class="chip hidden" data-remove>Remove</button></div>');
    if (!curve) {
      walletCore('dapp_provider_ion_position', { token: p.token }).then((pos) => {
        const sh = BigInt(String((pos && pos.shares) || '0'));
        if (sh > 0n) {
          const total = BigInt(String(p.shares || '0')), uy = BigInt(String(p.usdm_atomic || '0'));
          const mineUsd = total > 0n ? Number(sh * uy * 2n / total) / 1e8 : 0;
          row.querySelector('[data-mine]').textContent = 'You provide ≈ ' + usdText(mineUsd);
          const rm = row.querySelector('[data-remove]'); rm.classList.remove('hidden');
          rm.onclick = () => lpAct(row, 'ionRemove', { token: p.token, shares: sh.toString() });
        }
      }).catch(() => {});
      row.querySelector('[data-add]').onclick = () => lpAddForm(row, p);
    }
    return row;
  }));
}
// The list and the confirmation both use exact reserves. Round a half unit up,
// once, without converting the typed USDm amount or the reserve ratio to floats.
function lpAmounts(pool, text) {
  const y = ledgerUnitsAt(text,8);
  if (!y) throw Error('Enter a positive USDm amount with up to eight decimal places.');
  if (!validPaymentAmount(pool.token_atomic) || !validPaymentAmount(pool.usdm_atomic))
    throw Error('Cannot read the pool reserves. Refresh the pool before adding liquidity.');
  const base = BigInt(pool.usdm_atomic);
  const x = (y * BigInt(pool.token_atomic) + base / 2n) / base;
  if (!validPaymentAmount(String(x))) throw Error('The token amount is outside the supported range.');
  return {token:pool.token,tokenAtomic:String(x),usdmAtomic:String(y)};
}
function lpAddForm(row, p) {
  const old = row.querySelector('.lp-form'); if (old) { old.remove(); return; }
  const f = document.createElement('div'); f.className = 'lp-form';
  f.innerHTML = '<input class="amt-input" type="text" inputmode="decimal" placeholder="USDm to add">' +
    '<div class="card-note" data-q></div><button class="btn btn-primary full">Add liquidity</button><div class="send-status"></div>';
  row.appendChild(f);
  const inp = f.querySelector('input'), q = f.querySelector('[data-q]');
  function preview() {
    if (!inp.value) { q.textContent = "The token side is added at the pool's price."; return; }
    try {
      const terms = lpAmounts(p,inp.value.trim());
      q.textContent = 'With ' + potDecimal(terms.tokenAtomic) + ' ' + String(p.symbol || 'token') + " at the pool's price";
    } catch (e) { q.textContent = e.message; }
  }
  preview();
  inp.addEventListener('input',preview);
  f.querySelector('button').onclick = () => {
    let terms;
    try { terms = lpAmounts(p,inp.value.trim()); }
    catch (e) { f.querySelector('.send-status').textContent = e.message; return; }
    lpAct(row,'ionAdd',terms);
  };
}

// The core can acknowledge one order, a group of additions, or some of a
// removal. Acknowledgements cannot tell us if the assets or shares arrived.
function lpPublication(method,p,r,parts,creatorUnit) {
  const id = s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s) && !/^0+$/.test(s);
  const issued = o => confirmedWalletRead(o) && o.accepted === true && id(o.order_id) &&
    !['orders','parts_sent','complete','left_token_atomic','left_usdm_atomic'].some(k=>Object.hasOwn(o,k));
  let ids, partial = false;
  if (method === 'ionRemove') {
    if (!confirmedWalletRead(r) || r.accepted !== true || !Array.isArray(r.orders) ||
        !bondUnits(r.left_shares) || BigInt(r.left_shares) >= BigInt(p.shares) ||
        r.complete !== (r.left_shares === '0') || !Number.isSafeInteger(parts) ||
        (r.complete ? r.orders.length !== parts : r.orders.length >= parts)) return null;
    partial = !r.complete;
    ids = r.orders;
  } else if (issued(r)) {
    if (parts !== 1) return null;
    ids = [r.order_id];
  } else {
    const {status,...fields} = r || {};
    if (!['OK','PARTIAL'].includes(status) || !confirmedWalletRead(fields) ||
        ['accepted','complete','order_id'].some(k=>Object.hasOwn(r,k)) ||
        !Array.isArray(r.orders) || r.parts_sent !== r.orders.length || !r.orders.every(issued)) return null;
    partial = status === 'PARTIAL';
    if (!Number.isSafeInteger(parts) || (partial ? r.orders.length >= parts : r.orders.length !== parts)) return null;
    if (partial) {
      if (!bondUnits(r.left_token_atomic) || !bondUnits(r.left_usdm_atomic) ||
          BigInt(r.left_token_atomic) >= BigInt(p.tokenAtomic) || BigInt(r.left_usdm_atomic) >= BigInt(p.usdmAtomic) ||
          (r.left_token_atomic === '0' && r.left_usdm_atomic === '0')) return null;
    } else if (Object.hasOwn(r,'left_token_atomic') || Object.hasOwn(r,'left_usdm_atomic')) return null;
    ids = r.orders.map(o=>o.order_id);
  }
  if (!ids.length || !ids.every(id) || new Set(ids).size !== ids.length) return null;
  const fee = BigInt(ids.length) * BigInt(paymentUnits(String(NETWORK_FEE_USD)));
  const detail = ids.length + (ids.length === 1 ? ' order' : ' orders') + ' submitted · network fee ' + usdAtomicText(fee) +
    (method==='ionRemove' ? ' · creator payment '+usdAtomicText(BigInt(ids.length)*creatorUnit) : '');
  return {partial,text:(partial ? 'Partial submission. ' : '') + detail + ' · confirmation pending. ' +
    (partial ? 'Check Activity and balances before submitting any remainder.' : 'Check Activity for the outcome.')};
}
async function lpAct(row, method, params) {
  if (row.dataset.busy) return;
  row.dataset.busy = 'true';
  const controls = row.querySelectorAll('button,input');
  controls.forEach(el=>el.disabled=true);
  let st = row.querySelector('.lp-form .send-status') || row.querySelector('.send-status');
  if (!st) { st = document.createElement('div'); st.className = 'send-status'; row.appendChild(st); }
  st.className = 'send-status'; st.textContent = 'Opening the confirmation…';
  const uncertain = () => {
    st.className = 'send-status err';
    st.textContent = 'Order status uncertain. Check Activity and balances before trying again.';
  };
  let submitted = false, parts, creatorUnit;
  try {
    const reply = await _dappProviderCall(method, params, {
      own:true, submitting(count,unit) { submitted = true; parts = count; creatorUnit = unit; }
    });
    const result = lpPublication(method,params,reply,parts,creatorUnit);
    if (!result) { uncertain(); return; }
    st.className = result.partial ? 'send-status err' : 'send-status';
    st.textContent = result.text;
    if (method === 'ionAdd') {
      const input = row.querySelector('.lp-form input');
      if (input) { input.value = ''; input.dispatchEvent(new Event('input')); }
    }
  } catch (e) {
    const message = String(e?.message || e);
    if (submitted) uncertain();
    else if (message.startsWith('USER_DECLINED:')) st.textContent = '';
    else { st.className = 'send-status err'; st.textContent = message; }
  } finally {
    controls.forEach(el=>el.disabled=false);
    delete row.dataset.busy;
  }
}
let earnBalanceRead = 0;
async function loadEarn(opts) {
  const read = ++earnBalanceRead;
  // One snapshot supplies the staking balance, SAT note choices and one
  // pending purchase. Each subsequent user review still requests fresh data.
  const balance = balanceWithPotReceipt();
  try { wireEarnForm(balance); startEarnPoll(); renderTokenPools(); } catch (_) { /* the liquidity card's own reads say what failed */ }
  // A post-action refresh (right after a stake) passes {keepStatus:true} so the fresh green confirmation is NOT
  // wiped by this live-data refresh; a plain tab-entry (VIEW_LOADERS) passes nothing and clears any stale status.
  const st = document.getElementById('stakeStatus');
  if (st && !(opts && opts.keepStatus)) { st.textContent = ''; st.className = 'send-status'; }
  // ⛔ IN-FLIGHT ACTIONS: a stake still in flight (or sent and waiting for its block) is shown again on return, never blanked
  if (st && !(opts && opts.keepStatus)) {
    walletCore('wallet_actions').then((a) => {
      const cur = ((a && a.actions) || []).find((x) => x.kind === 'stake' && (x.outcome === 'in_flight' || x.outcome === 'published'));
      if (cur && read === earnBalanceRead && !st.textContent) st.textContent = 'Your stake of ' + Number(cur.usdm).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' USDm: ' + cur.phase;
    }).catch(() => {});
  }
  refreshPot(); // §BR-3 17.5: the repayment pot card, only after a theft
  const setStat = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  // Spendable balance drives what you can stake (live mirror, read fresh each entry).
  const avail = document.getElementById('stakeAvail');
  try {
    const b = await balance;
    if (read !== earnBalanceRead) return;
    if (avail) avail.textContent = verifiedHomeRead(b) ? 'Spendable: ' + potDecimal(b.atomic) + ' USDm' : 'Spendable: —';
  } catch (e) {
    if (read !== earnBalanceRead) return;
    if (avail) avail.textContent = (e && e.notInApp) ? 'Open the MoneroUSD app to stake.' : 'Spendable: —';
  }
  // Hero stats — YOUR stake (privacy-correct: only the wallet knows its stakes), the LIVE governance-set target APR
  // + stake lock (real consensus params mirrored from the node), and the network's staked-note count.
  try {
    const ms2 = await walletCore('wallet_my_stake');
    if (read !== earnBalanceRead) return;
    const {staked_atomic:total, pending_text:pending, ready_text:ready, accrued_text:earned, apr_bps:rate} = ms2 || {};
    if (![total,pending,ready,earned].every(bondUnits) || BigInt(total) !== BigInt(pending) + BigInt(ready) ||
        typeof ms2.stake_paused !== 'boolean' || ms2.can_unstake !== (ready !== '0') ||
        ms2.is_staking !== (total !== '0') || !Number.isSafeInteger(rate) || rate < 0) throw Error('Inconsistent stake');
    setStat('earnStaked', usdAtomicText(total).slice(1) + ' USDm' + (earned !== '0' ? '  ·  +' + potDecimal(earned) + ' earned' : ''));
    setStat('earnApr', rate ? (rate / 100).toFixed(2) + '%' : 'Paused');
    setStat('earnYieldUsd', usdAtomicText(BigInt(total) * BigInt(rate) / 10000n) + ' / year');
    setStat('earnStakePending', pending === '0' ? '' : potDecimal(pending) + ' USDm confirming — ' +
      String(ms2.pending_reason || 'ready once the chain folds it'));
    setStat('earnClaimable', usdAtomicText(earned).slice(1) + ' USDm');
    document.getElementById('rewardRow')?.classList.toggle('has-reward', earned !== '0');
    const paused = ms2.stake_paused;
    document.getElementById('btnStake').disabled = paused;
    for (const id of ['btnUnstake','btnClaimReward']) document.getElementById(id).disabled = paused || !ms2.can_unstake;
    if (paused && st && !opts?.keepStatus) { st.className = 'send-status'; st.textContent = String(ms2.paused_reason || 'Staking is paused.'); }
  } catch (_) {
    if (read !== earnBalanceRead) return;
    for (const id of ['earnStaked','earnApr','earnClaimable','earnYieldUsd']) setStat(id, '—');
    setStat('earnStakePending', 'Stake details unavailable.');
    document.getElementById('rewardRow')?.classList.remove('has-reward');
    for (const id of ['btnClaimReward','btnUnstake']) document.getElementById(id).disabled = true;
  }
}

// Stake, Harvest and Unstake all affect one position. Keep the review and
// reply with its owner, even when a tab switch leaves an operation running.
let stakeAction = null;
function doStake() { return reviewStake('stake', 'btnStake'); }
function doClaim() { return reviewStake('harvest', 'btnClaimReward'); }
function doUnstake() { return reviewStake('unstake', 'btnUnstake'); }

function stakeBatchText(r, exit) {
  const n = exit ? r?.unstaked : r?.harvested;
  if (!Number.isSafeInteger(n) || n < 0 || !Number.isSafeInteger(r?.requested) || n > r.requested ||
      !bondUnits(r.reward_atomic) || r.fee_atomic !== '0') return null;
  if (exit && (!n || !bondUnits(r.principal_atomic) || r.principal_atomic === '0' || !bondUnits(r.pending_atomic))) return null;
  if (!exit && (n === 0) !== (r.reward_atomic === '0')) return null;
  if (!n) return r.requested === 0 ? 'No reward accrued yet.' : null;
  const action = exit ? 'Unstake' : 'Harvest';
  const principal = exit ? potDecimal(r.principal_atomic) + ' USDm principal and ' : '';
  const remaining = exit && r.pending_atomic !== '0' ? ' Another ' + potDecimal(r.pending_atomic) + ' USDm is still confirming.' : '';
  return action + ' submitted for ' + n + ' of ' + r.requested + ' stakes · ' + principal +
    potDecimal(r.reward_atomic) + ' USDm reward · confirmation pending.' + remaining;
}

async function reviewStake(kind, id) {
  const btn = document.getElementById(id);
  if (stakeAction || btn.disabled || state.openingWallet) return;
  const session = _activitySession, network = state.net, view = state.view;
  const current = () => session === _activitySession && network === state.net && !state.openingWallet;
  const entry = kind === 'stake', exit = kind === 'unstake';
  const st = document.getElementById(entry ? 'stakeStatus' : 'claimStatus');
  const input = document.getElementById('stakeAmount'), text = input.value, units = entry && paymentUnits(text);
  const problem = message => { st.className = 'send-status err'; st.textContent = message; };
  if (entry && !units) return problem('Enter a positive amount with up to eight decimal places.');
  const ticket = {};
  stakeAction = ticket;
  let phasePoll, submitted = false;
  st.className = 'send-status';
  st.textContent = '';
  try {
    // Read before consent so the approved command can be submitted immediately.
    const before = entry || exit ? await _stakeTotalNow() : null;
    if (!current() || view !== state.view || btn.disabled || (entry && input.value !== text)) return;
    const lines = [{ label: 'Network fee', usd: 0, detail: 'No additional USDm is spent.' }];
    if (entry) lines.unshift({label:'You stake', usdAtomic:units, exact:true, detail:potDecimal(units)+' USDm'});
    const title = entry ? 'Stake ' + potDecimal(units) + ' USDm' : exit ? 'Unstake your USDm' : 'Harvest your stake reward';
    const warning = entry ? 'Staked USDm cannot be spent until you unstake. You can unstake at any time. Rewards come from network fees and depend on the available pool.' :
      exit ? 'This submits every ready stake for return with its reward. Confirming stakes remain staked. Wait for spendable credit before using the returned funds.' :
      'Each ready stake with a reward restarts today. Its reward is submitted to your wallet. Wait for confirmation before spending it.';
    if (!await confirmCost({title, lines, warning, confirmLabel:entry ? 'Stake' : exit ? 'Unstake' : 'Harvest'})) return;
    if (!current()) return;
    if (view !== state.view || btn.disabled || (entry && input.value !== text)) return problem('The stake changed. Review it again.');
    submitted = true;
    st.textContent = 'Waiting for your approval…';
    if (entry) {
      phasePoll = setInterval(async () => {
        try {
          const actions = await walletCore('wallet_actions');
          const phase = actions?.actions?.find(a => a.kind === 'stake' && a.outcome === 'in_flight')?.phase;
          if (current() && stakeAction === ticket && phase) st.textContent = phase + '…';
        } catch (_) { /* The next tick reads again. */ }
      }, 1000);
      const r = await walletCore('wallet_stake', { amount_usdm:Number(text), lock_tier:0 });
      if (!current()) return;
      if (r?.published !== true || r.principal_atomic !== String(units) || r.reward_atomic !== '0' || r.fee_atomic !== '0')
        return problem('Stake publication uncertain. Check Activity before trying again.');
      st.textContent = 'Stake sent — waiting for its block. ' + potDecimal(units) + ' USDm pending.';
      trackPending(title, chainCheck.stakePosition(before + BigInt(units)), 'visible in Your stake · finality unverified');
      if (input.value === text) input.value = '';
    } else {
      const r = await walletCore(exit ? 'wallet_unstake' : 'wallet_claim_stake_reward');
      if (!current()) return;
      const result = stakeBatchText(r, exit);
      if (!result || (exit && BigInt(r.principal_atomic) > before)) return problem('Submission uncertain. Check your stake and balance before trying again.');
      st.textContent = result;
      if ((exit ? r.unstaked : r.harvested) !== r.requested) problem(result + ' Some requests were not confirmed. Check Activity before trying again.');
      if (exit) trackPending(title, chainCheck.stakePosition(before - BigInt(r.principal_atomic)), 'stake reduced · spendable return unverified');
    }
    setTimeout(() => { if (current()) { renderBalance(); if (state.view === 'earn') loadEarn({ keepStatus:true }); } }, 400);
  } catch (e) {
    if (current()) problem((submitted ? 'Submission unconfirmed. ' : 'Nothing submitted. ') + String(e?.message || e));
  } finally {
    clearInterval(phasePoll);
    if (stakeAction === ticket) stakeAction = null;
  }
}
function bondUnits(s) {
  return typeof s === 'string' && /^(0|[1-9]\d{0,19})$/.test(s) && BigInt(s) <= 0xffffffffffffffffn;
}
function bondAmount(n) { return atomicDecimal(n, 8) + ' SAT'; }

// The approval and the core both receive the same plain decimal SAT amount.
// Even adjacent amounts above Number.MAX_SAFE_INTEGER must stay distinct.
function validatorSatUnits(text) {
  return ledgerUnitsAt(text, 8);
}
function ledgerUnitsAt(text, places) {
  if (!Number.isInteger(places) || places < 0 || places > 18) return null;
  const d = paymentDecimal(text), zeros = d && places + d.power;
  if (!d || zeros < 0 || d.significant.length + zeros > 20) return null;
  const units = d.significant + '0'.repeat(zeros);
  return bondUnits(units) ? BigInt(units) : null;
}

// Publication only. A seat is confirmed later by the chain.
function bondPublicationText(r, requested) {
  if (!confirmedWalletRead(r) || r.verdict !== 'PUBLISHED' || r.requested_atomic !== String(requested) || r.fee_atomic !== '0' ||
      ![r.piece_atomic, r.weight_atomic, r.target_atomic].every(bondUnits)) return null;
  const piece = BigInt(r.piece_atomic), weight = BigInt(r.weight_atomic), target = BigInt(r.target_atomic);
  if (piece === 0n || piece > requested || weight < piece || target !== weight - piece + BigInt(requested) ||
      r.pieces_left !== (target > weight) || r.rebond !== (weight > piece)) return null;
  return 'Bond submitted for ' + bondAmount(piece) + ' of ' + bondAmount(requested) + ' · confirmation pending. Target weight ' + bondAmount(target) + '.' +
    (r.pieces_left ? ' The wallet adds the rest as each piece seats.' : '');
}

// Controls for the same position share one review until its reply arrives.
function beginValidatorReview(ids = ['btnBond','btnUnbond','btnBecomeValidator']) {
  const buttons = ids.map(id => document.getElementById(id));
  if (state.openingWallet || buttons.some(b => !b || b.disabled)) return null;
  const revision = _paymentRevision, network = state.net, view = state.view;
  for (const button of buttons) button.disabled = true;
  return {
    current: () => !state.openingWallet && revision === _paymentRevision && network === state.net &&
      view === state.view && buttons.every(button => button.isConnected),
    finish: () => { for (const button of buttons) button.disabled = false; }
  };
}

async function doBond() {
  const st = document.getElementById('bondStatus'), input = document.getElementById('bondAmount'), btn = document.getElementById('btnBond');
  if (btn.disabled) return;
  const text = input.value, units = validatorSatUnits(text);
  const error = msg => { st.className = 'send-status err'; st.textContent = msg; };
  if (!units) return error('Enter a positive SAT amount in whole base units.');
  const shown = bondAmount(units);
  const review = beginValidatorReview();
  if (!review) return;
  const session = state.holdings;
  const current = () => review.current() && session === state.holdings;
  let submittedRequest = false;
  try {
    st.className = 'send-status'; st.textContent = 'Checking spendable SAT…';
    const funds = await refreshBondAvail();
    if (!current()) return;
    st.textContent = '';
    if (!funds) return error('Cannot verify spendable SAT. Nothing was submitted.');
    if (input.value !== text) return error('The bond changed. Review it again. Nothing was submitted.');
    // The wallet seats a bond in pieces. The single-note delegation limit does not apply.
    if (units > BigInt(funds.total)) return error('You can bond up to ' + bondAmount(funds.total) + '. Nothing was submitted.');
    const remainder = bondAmount(BigInt(funds.total) - units);
    if (!(await confirmCost({ title: 'Bond ' + shown, confirmLabel: 'Bond',
      lines: [{ label: 'You bond', usd: null, detail: shown + ' — no live SAT dollar price' },
        { label: 'Your SAT', usd: null, detail: 'Spendable now: ' + bondAmount(funds.total) + ' · After full bond: ' + remainder },
        { label: 'Network fee', usd: 0, detail: 'no USDm is spent' }],
      warning: 'Bonded SAT is locked until you unbond. The default unbonding window is 21 days. A validator can lose part of the bond through slashing.' }))) return;
    if (!current()) return;
    st.textContent = 'Checking spendable SAT…';
    const confirmed = await refreshBondAvail();
    if (!current()) return;
    if (input.value !== text || funds.total !== confirmed?.total || funds.total !== governanceFunds?.total)
      return error('The bond or available SAT changed. Review it again. Nothing was submitted.');
    st.className = 'send-status'; st.textContent = 'Submitting the bond…';
    submittedRequest = true;
    const r = await walletCore('wallet_bond_sat', { amount_sat: atomicDecimal(units, 8) });
    if (!current()) return;
    if (r?.verdict === 'REJECTED') return error('The node rejected the bond.');
    const submitted = bondPublicationText(r, units);
    if (!submitted) return error('Bond status uncertain. Check your validator weight before trying again.');
    st.className = 'send-status';
    st.textContent = submitted;
    if (input.value === text) input.value = '';
    setTimeout(() => { if (current()) { renderBalance(); loadGovernance({ keepStatus: true }); } }, 400);
  } catch (e) {
    if (current()) error((submittedRequest ? 'Bond publication unconfirmed. ' : 'Nothing was submitted. ') + String(e?.message || e));
  } finally { review.finish(); }
}
// ⭐ §22 4 — "BECOME A VALIDATOR" IN ONE TAP: one confirmation naming the bond, the $0.00 fee, what the computer must do, the
// 21-day exit and what each slash costs; the core bonds all the SAT it can spend, piece by piece (refused on a phone, which is pointed to
// delegation); then the keep-awake question, asked once.
async function doBecomeValidator() {
  const st = document.getElementById('bvStatus'), review = beginValidatorReview();
  if (!review) return;
  const { current } = review;
  const error = msg => { st.className = 'send-status err'; st.textContent = msg; };
  st.className = 'send-status'; st.textContent = '';
  try {
    const funds = await refreshBondAvail();
    if (!current()) return;
    if (!funds) {
      return error('Spendable SAT could not be verified. Nothing was submitted.');
    }
    const units = funds.total;
    const empty = units === '0';
    if (!(await confirmCost({ title: 'Become a validator', confirmLabel: empty ? 'Check eligibility' : 'Become a validator',
      lines: [{ label: 'You bond', usd: null, detail: empty ? '0 SAT approved. No SAT will be bonded.' :
        bondAmount(units) + ' — all your spendable SAT' }, { label: 'Network fee', usd: 0, detail: 'no USDm is spent' }],
      warning: 'This computer must stay online. The default exit window is 21 days. Seven days offline retires it. Double-signing or a bad key burns its bond. Helping steal from the reserve burns the bond and delegated SAT.' }))) return;
    if (!current()) return;
    if (governanceFunds?.total !== units) return error('Available SAT changed. Review the bond again. Nothing was submitted.');
    st.textContent = empty ? 'Checking eligibility…' : 'Submitting the bond…';
    const r = await walletCore('wallet_become_validator', { reviewed_atomic: units });
    if (!current()) return;
    if (r?.verdict === 'REJECTED') return error('The node rejected the bond.');
    const submitted = !empty && r?.became_validator === true && bondPublicationText(r, BigInt(units));
    if (!submitted) return error('Bond status uncertain. Check your validator weight before trying again.');
    st.textContent = submitted;
    try {
      const awake = await confirmCost({ title: 'Keep this computer awake while validating?', confirmLabel: 'Keep awake',
        lines: [{ label: 'Cost', usd: 0, detail: 'it uses more power while plugged in' }],
        warning: 'The computer may sleep and stop validating. A closed laptop lid still sleeps on battery. You can change this setting later.' });
      if (current()) await walletCore('wallet_set_keep_awake', { on: !!awake });
    } catch (_) {
      if (current()) st.textContent = submitted + ' The keep-awake setting could not be saved.';
    }
    setTimeout(() => { if (current()) loadGovernance({ keepStatus: true }); }, 400);
  } catch (e) {
    if (!current()) return;
    const msg = String(e?.message || e);
    error(msg.startsWith('Validators must stay online') ? msg + ' (Delegate SAT is below.)' : 'Bond publication unconfirmed. ' + msg);
    if (msg.startsWith('Validators must stay online')) document.getElementById('delegateCard')?.scrollIntoView({ behavior: 'smooth' });
  } finally { review.finish(); }
}
// §22 4 — the validator's status card: uptime as the chain records it, whether it is drawn this hour, and what it has earned.
// The SAT status already contains the attached node's bond. Display one
// snapshot across the card, minimum, node weight and validator summary.
function renderValidatorStatus(mb) {
  const show = (id, text) => { document.getElementById(id).textContent = text; };
  const { required, custody, finality, weight, earned } = mb?.exact || {};
  const minimum = bondUnits(required) ? bondAmount(required) : '—';
  show('govReqBondHero', minimum);
  show('govReqBond', '🛡 Required bond: ' + minimum);
  show('govMyWeight', bondUnits(weight) ? BigInt(weight).toLocaleString() : '—');
  const seated = (bondUnits(custody) && custody !== '0') || mb?.retired === true;
  document.getElementById('validatorStatusCard').hidden = !seated;
  show('vsBondLock', seated && bondLockText(mb.lock) || '—');
  show('vsUptime', seated && governanceUnits(mb.uptime_windows) && governanceUnits(mb.uptime_active) &&
    mb.uptime_active <= mb.uptime_windows ? (mb.uptime_windows > 0
      ? (mb.uptime_pct + '% · ' + mb.uptime_active + ' of ' + mb.uptime_windows + ' hours on duty')
      : 'starting — its first hour is counting') : '—');
  show('vsDrawn', !seated ? '—' : mb.retired ? 'retired after seven days offline — unbond to take the SAT back, or bond again'
    : mb.drawn === true ? 'on duty' : mb.drawn === false ? 'resting — back on duty the hour after it next checks in' : '—');
  show('vsEarned', (seated && bondUnits(earned) ? usdAtomicText(earned) + ' USDm' : '—') +
    (seated && typeof mb.rebond === 'string' && mb.rebond ? ' · ' + mb.rebond : ''));
  show('keepAwakeState', seated && mb.keep_awake ? 'on' : 'off');
  show('keepAwakeToggle', seated && mb.keep_awake ? 'Turn off' : 'Turn on');
  if (![weight,finality,custody].every(bondUnits)) return '—';
  if (weight === '0' && finality === '0' && custody === '0') return 'not bonded';
  return atomicDecimal(finality, 8) + ' USDm finality · ' + bondAmount(custody) + ' custody';
}
async function toggleKeepAwake() {
  const on = document.getElementById('keepAwakeState').textContent !== 'on';
  try { await walletCore('wallet_set_keep_awake', { on }); } catch (_) {}
  await loadGovernance({keepStatus:true});
}
// The node reports two independent minimum waits after the exit takes
// effect. Block counts cannot be converted to elapsed chain time.
function unbondDelayText(reply) {
  const blocks = reply?.collateral_returns_after_blocks;
  const time = reply?.collateral_returns_after_chain_ms;
  if (!confirmedWalletRead(reply) || reply.status !== 'OK' || reply.verdict !== 'PUBLISHED' ||
      (Object.hasOwn(reply,'fee_atomic') && ![0,'0'].includes(reply.fee_atomic)) ||
      ![blocks,time].every(n => Number.isSafeInteger(n) && n > 0)) return null;
  return blocks + (blocks === 1 ? ' block' : ' blocks') + ' and ' + chainDurationText(time) + ' of chain time';
}

function chainDurationText(time) {
  const parts = [];
  for (const [scale,unit] of [[86400000,'day'],[3600000,'hour'],[60000,'minute'],[1000,'second'],[1,'ms']]) {
    const n = Math.floor(time / scale);
    if (n) parts.push(n + ' ' + unit + (n === 1 || unit === 'ms' ? '' : 's'));
    time %= scale;
  }
  return parts.join(' ');
}

function bondLockText(lock) {
  const {tip, maturity} = lock || {};
  if (!bondUnits(tip) || (maturity !== null && !bondUnits(maturity))) return null;
  return 'Chain tick ' + tip + ' · ' + (maturity === null ? 'No bond lock reported' : 'Bond maturity at tick ' + maturity);
}

// The open wallet's validator weights are separate from the amount typed
// for a new bond. Never quote them as a guaranteed return.
async function readExitPosition() {
  const row = await walletCore('wallet_my_bond', {reviewOnly:true}).catch(() => null);
  if (!confirmedWalletRead(row)) return null;
  const { custody, finality, weight } = row?.exact || {};
  const clock = bondLockText(row?.lock);
  const id = row?.validator_id;
  if (typeof id !== 'string' || !/^[a-f0-9]{64}$/i.test(id) || /^0+$/.test(id) ||
      !clock || ![custody, finality, weight].every(bondUnits) || BigInt(custody) + BigInt(finality) !== BigInt(weight)) return null;
  return {id, custody, finality, weight, tip:row.lock.tip, maturity:row.lock.maturity, clock};
}

async function doUnbond() {
  const st = document.getElementById('bondStatus'), review = beginValidatorReview();
  if (!review) return;
  const uncertain = () => {
    st.className = 'send-status err';
    st.textContent = 'Unbond status uncertain. Check your validator position before trying again.';
  };
  try {
    const stop = reason => {
      st.className = 'send-status err';
      st.textContent = reason + ' Nothing submitted.';
    };
    const position = await readExitPosition();
    if (!review.current()) return;
    if (!position) return stop('Could not verify the current validator position.');
    const { custody, finality, tip, maturity, clock } = position;
    if (maturity !== null && BigInt(tip) < BigInt(maturity)) {
      return stop('Your bond is locked until chain tick ' + maturity + '. The current tick is ' + tip + '.');
    }
    const weights = bondAmount(custody) + ' custody · ' + atomicDecimal(finality, 8) + ' USDm finality';
    const approved = await confirmCost({
      trade: true, title: 'Unbond your full validator stake?', confirmLabel: 'Unbond',
      lines: [
        { label: 'Validator weights', detail: weights, validator: position.id },
        { label: 'Network fee', usd: 0, detail: clock + '. This exits the entire position, regardless of the amount in the bond field.' }
      ],
      warning: 'When the exit takes effect, validator earnings stop. Your SAT stays locked and subject to slashing until both the required blocks and the chain time have passed.'
    });
    if (!approved || !review.current()) return;
    st.className = 'send-status'; st.textContent = 'Checking the validator position…';
    const current = await readExitPosition();
    if (!review.current()) return;
    if (!current || current.id !== position.id || current.custody !== custody || current.finality !== finality ||
        current.maturity !== maturity || BigInt(current.tip) < BigInt(tip)) {
      return stop('The validator position changed or could not be rechecked. Review it again.');
    }
    st.className = 'send-status'; st.textContent = 'Submitting unbond…';
    const reply = await walletCore('wallet_unbond', {reviewed:{
      validator_id:current.id, exact:{custody, finality, weight:current.weight},
      lock:{tip:current.tip, maturity}
    }});
    if (!review.current()) return;
    if (reply?.verdict === 'REJECTED' || reply?.error === 'UNBOND_REFUSED') {
      st.className = 'send-status err';
      st.textContent = 'The node refused the unbond. Check your validator position.';
      return;
    }
    const delay = unbondDelayText(reply);
    if (!delay) return uncertain();
    st.textContent = 'Unbond submitted · confirmation pending. Validator ' + position.id +
      '. Reviewed weights ' + weights + '. Network fee $0.00. Once the exit takes effect, SAT stays locked and subject to slashing for at least ' +
      delay + '. Check your spendable balance for the return.';
    void refreshBondAvail();
  } catch (_) {
    if (review.current()) uncertain();
  } finally { review.finish(); }
}
function shortAddr(a) { a = a || ''; return a.length > 22 ? a.slice(0, 12) + '…' + a.slice(-8) : a; }
async function loadSettings() {
  renderWalletsList(); // MANY SEEDS: the wallets saved on this device, the open one marked
  const rows = document.getElementById('settingsRows');
  rows.innerHTML = '<div class="settings-empty">Loading…</div>';
  try {
    const s = await walletCore('wallet_settings');
    rows.innerHTML =
      settingsLine('Network', s.network || 'testnet') +
      settingsLine('Node', s.node_url || '') +
      settingsLine('Data dir', s.data_dir || '') +
      settingsLine('Scan key', s.scan_fingerprint || '') +
      settingsLine('Address', shortAddr(s.address));
  } catch (e) {
    rows.innerHTML = '<div class="settings-empty">' + ((e && e.notInApp)
      ? 'Open the MoneroUSD app to read settings.' : ('Settings unavailable: ' + escapeHtml(e && (e.message || e)))) + '</div>';
  }
  loadDeviceSlot();
  wireUpdates(); // §BR-10: the Updates card
  wireAutoOpsec();
  wireSupportFee();
}
// Settings and the payment review must agree on the opt-in and its rate.
async function supportTerms() {
  const r = await walletCore('wallet_support_fee').catch(() => null);
  return walletReplyOk(r) && typeof r.on === 'boolean' && r.bps === 10 ? r : null;
}
function wireSupportFee() {
  wireWalletChoice('settingsSupport', supportTerms, on => walletCore('wallet_set_support_fee',{on}),
    () => ({title:'Support the team with 0.10% of USDm payments?',confirmLabel:'Turn on',
      lines:[{label:'Support on a $100 payment',usdAtomic:'10000000',exact:true,
        detail:'Rounded down to whole USDm base units and collected weekly.'}],
      warning:'Future payment reviews will include this optional cost. You can turn it off in Settings.'}),
    r => r.on ? '0.10% of each accepted USDm payment goes toward development. Collected weekly.' :
      'No support fee. Turning it on adds $0.10 per $100 in USDm payments, collected weekly.');
}
// ⭐ DB-329 step 3 — this seed's DEVICES. Each device writes its change under its own slot, so two devices on one seed
// never give two payments the same tag. The first device (slot 0) adds: it pays a tiny self-note "marker" to the next
// slot, and the new device, restored from the seed, claims that slot as its first act. Every state is read from the
// wallet core (which reads the chain); the button is live only where the core would accept it.
async function loadDeviceSlot() {
  const rows = document.getElementById('deviceSlotRows');
  const btn = document.getElementById('btnAddDevice');
  if (!rows) return;
  try {
    const s = await walletCore('wallet_device_slot_status');
    const status = {
      decided: 'Settled',
      settling: 'Settling — reading the chain for a waiting add (sends wait until this settles)',
      claiming: 'Claiming slot ' + s.claiming_slot + ' — sends wait until the claim confirms',
      needs_add: 'Another device took the slot this one was added for — add this device again from your first device',
    }[s.status] || String(s.status);
    rows.innerHTML =
      settingsLine('This device', s.device_slot === 0 ? 'Slot 0 (first device)' : 'Slot ' + s.device_slot) +
      settingsLine('Status', status) +
      (s.pending_add ? settingsLine('Add waiting', 'Slot ' + s.pending_add + ' — restore the seed on the new device once it confirms') : '');
    if (btn) btn.disabled = !(s.status === 'decided' && s.device_slot === 0 && !s.pending_add);
  } catch (e) {
    rows.innerHTML = '<div class="settings-empty">' + ((e && e.notInApp)
      ? 'Open the MoneroUSD app to manage devices.' : ('Devices unavailable: ' + escapeHtml(e && (e.message || e)))) + '</div>';
    if (btn) btn.disabled = true;
  }
}
const _btnAddDevice = document.getElementById('btnAddDevice');
if (_btnAddDevice) _btnAddDevice.addEventListener('click', async () => {
  const st = document.getElementById('addDeviceStatus');
  // Two clicks (arm + confirm): an add pays a real (tiny) self-note on chain.
  if (_btnAddDevice.dataset.armed !== '1') {
    _btnAddDevice.dataset.armed = '1';
    _btnAddDevice.textContent = 'Tap again to add a device (pays a tiny marker to yourself)';
    setTimeout(() => { _btnAddDevice.dataset.armed = '0'; _btnAddDevice.textContent = 'Add a device'; }, 5000);
    return;
  }
  _btnAddDevice.dataset.armed = '0';
  _btnAddDevice.textContent = 'Add a device';
  if (st) { st.className = 'send-status'; st.textContent = 'Adding — paying the slot marker…'; }
  try {
    const r = await walletCore('wallet_add_device');
    if (st) {
      st.className = 'send-status ok';
      st.textContent = '✓ Device slot ' + r.device_slot + ' is waiting. Once it confirms, restore your seed on the new device; it claims this slot on its own.';
    }
  } catch (e) {
    if (st) { st.className = 'send-status err'; st.textContent = 'Not added: ' + (e && (e.message || e)); }
  }
  setTimeout(loadDeviceSlot, 400);
});
// Show the Pay panel OR the Request(POS) checkout — the two are merged under the debit card.
function setSendMode(mode) {
  _paymentRevision++;
  for (const b of document.querySelectorAll('#segPay, #segRequest')) b.classList.toggle('active', b.dataset.mode === mode);
  const pay = document.getElementById('payPanel');
  const req = document.getElementById('requestPanel');
  if (pay) pay.style.display = mode === 'pay' ? '' : 'none';
  if (req) req.style.display = mode === 'request' ? '' : 'none';
  // NOTE: an active charge SURVIVES a tab switch (like a Stripe terminal — the merchant can glance at their balance
  // without dropping the sale); the running monitor keeps watching in the background and self-expires at 120s. The
  // explicit Cancel button (or starting a new Charge) is the only reset.
}
// The Pay hub — a MonerousD debit card showing the LIVE balance + this wallet's @username handle (or a short
// address fingerprint if no handle is claimed yet), then the Pay / Request(POS) panels beneath it.
async function loadSend() {
  const st = document.getElementById('sendStatus');
  if (st) { st.textContent = ''; st.className = 'send-status'; }
  setSendMode('pay');
  await renderUsdBalance({ refreshOwner:true });
}

// The core exports monerousd:<address>?amount=<usdm>. Distinguish a
// malformed request from an ordinary recipient or a separate shop link.
function parsePayUri(s) {
  s = (s || '').trim();
  if (s.indexOf('monerousd:') !== 0) return null;
  // A shop's payment link and a seller's sale link share the scheme but are not an address: goods.js reads them and
  // shows what they offer before anything is paid.
  if (s.indexOf('monerousd:pay?') === 0 || s.indexOf('monerousd:sale?') === 0) return null;
  const rest = s.slice('monerousd:'.length);
  const q = rest.indexOf('?');
  const address = (q === -1 ? rest : rest.slice(0, q)).trim();
  if (!address || /\s|#/.test(address) || rest.includes('#')) return {invalid:true};
  const params = new URLSearchParams(q === -1 ? '' : rest.slice(q + 1));
  let amount = '';
  for (const [name, value] of params) {
    const key = name.toLowerCase();
    if ((key === 'asset' || key === 'currency') && value.toUpperCase() !== 'USDM') return {invalid:true};
    if (key !== 'amount') continue;
    const units = paymentUnits(value);
    if (amount || !units) return {invalid:true};
    amount = atomicDecimal(units, 8);
    if (paymentUnits(amount) !== units) return {invalid:true};
  }
  return {address, amount};
}

// Pasting and pressing Send use the same rule. Replace the entire prior
// draft, including Max and dollar mode. A bare address link has no amount.
function applyPayUri(refresh = false) {
  const dest = document.getElementById('sendTo');
  const request = parsePayUri(dest.value);
  if (!request) return true;
  document.getElementById('sendAsset').value = 'USDM';
  const field = setSendAsset();
  paintSendAvailable(null);
  const st = document.getElementById('sendStatus');
  delete st.dataset.balanceHint;
  if (request.invalid) {
    st.className = 'send-status err';
    st.textContent = 'Check the payment link. Use one exact USDm amount. Nothing was sent.';
    return false;
  }
  dest.value = request.address;
  field.querySelector('.amt-coin').value = request.amount;
  amtAlt(field);
  if (refresh) {
    st.className = 'send-status';
    st.textContent = '';
    renderUsdBalance();
  }
  return true;
}

// Broadcast-on-press: prove the 4-gate WHIR spend carrier locally + submit it to the user's own node.
// Reflects the node's REAL status — honest PENDING on accept, the node's own reason on reject.
// Only an explicitly degraded read can recover here. Each attempt uses the same
// ordered balance read as Home. The timer bounds review preparation, never a send.
// Quote both costs once. The weekly support charge is separately optional
// and the wallet may never add it after a zero-cost review.
const paymentPrincipalFormat = new Intl.NumberFormat(undefined,{maximumFractionDigits:8});
function paymentPrincipalText(units) {
  return paymentPrincipalFormat.format(potDecimal(units));
}
async function cashReviewTerms(balance, units, amount, to) {
  const quote = await quotedAssetFee(balance, 'USDM', units);
  const opt = await supportTerms();
  // Only the payment and network fee are taken from the funding notes.
  // The combined cost can exceed the safe integer range even if the debit fits.
  const debit = BigInt(units) + BigInt(quote.max_fee_atomic);
  if (amount !== units / 1e8 || !Number.isSafeInteger(balance.atomic) || debit > BigInt(balance.atomic)) {
    throw Error('The payment and network fee exceed the verified spendable amount. Nothing was sent.');
  }
  const support = opt?.on ? BigInt(units) * BigInt(opt.bps) / 10000n : 0n;
  const principal = paymentPrincipalText(units);
  const lines = [
    {label:'You send', usdAtomic:units, exact:true, detail:principal + ' USDm', recipient:to},
    {label:'Network fee', usdAtomic:quote.max_fee_atomic, cost:true,
      detail:quote.pieces > 1 ? quote.pieces + ' notes at ' + usdExactText(NETWORK_FEE_USD) + ' each' : ''}
  ];
  if (opt?.on) {
    lines.push({label:'Payment with network fee',usdAtomic:String(debit),exact:true},
      {label:'Weekly support (0.10%)',usdAtomic:String(support),exact:true,
        detail:'Collected separately. Turn off in Settings.'});
  } else if (!opt) {
    lines.push({label:'Support unavailable',usdAtomic:'0',exact:true,
      detail:'The setting could not be verified. No support fee applies to this payment.'});
  }
  lines.push({label:opt?.on ? 'Total including support' : 'Total',usdAtomic:String(debit+support),exact:true});
  return {...quote, support:Number(support), lines};
}

async function reviewAppPayment(p, site) {
  const text = String(p.amount ?? p.amountUsdm), to = p.to, units = paymentUnits(text);
  if (!units || typeof to !== 'string' || !to.trim()) throw Error('Enter a recipient and an exact USDm amount.');
  const amount = Number(text), network = state.net, revision = _paymentRevision, session = _activitySession;
  const sameWallet = () => network === state.net && session === _activitySession && !session.signal.aborted;
  const current = () => sameWallet() && revision === _paymentRevision && !state.openingWallet;
  const balance = await walletCore('wallet_balance');
  if (!current() || usdSendHold(amount, balance)) throw Error('Check the current wallet balance before sending.');
  const terms = await cashReviewTerms(balance, units, amount, to);
  if (!current()) throw Error('The wallet changed. Review the payment again.');
  const warning = site ? ' This request comes from ' + site + '. Only send if you meant to pay this site.'
    : ' Only confirm if you started this payment in the app.';
  if (!await confirmCost({title:(site || 'An app') + ' asks you to send ' + usdAtomicText(units),
      confirmLabel:'Send', lines:terms.lines, warning:WARN_IRREVERSIBLE + warning})) {
    throw Error('USER_DECLINED: the user cancelled in the wallet');
  }
  if (!current()) throw Error('The wallet changed. Review the payment again.');
  const r = await _tauriInvoke('dapp_provider_transfer', {to, amountUsdm:amount, maxFeeAtomic:terms.max_fee_atomic, supportFeeAtomic:terms.support});
  // Keep the selector in this wallet. An input spend is not proof of payee credit.
  const queued = queuedCashSubmission(r), submitted = cashSubmission(r,units,terms);
  if (sameWallet()) {
    const label = 'Payment from an app';
    if (submitted) trackPending(label,chainCheck.send(r.nullifier_hex,r.inputs,units),
      r.inputs === 1 ? 'sender input spent' : r.inputs + ' sender inputs spent');
    else trackPending(label,() => ({observed:queued ? 'Queued. Check Activity.' : 'Payment unverified. Check Activity.'}));
  }
  if (!site) return r;
  if (queued || submitted) return {status:r.status};
  throw Error('Payment status uncertain. Check the wallet before sending again.');
}

// A refresh can overtake either half of a review. Discard the whole
// stale pair and request a new balance and quote within the same budget.
// Only reads are retried. The dialog and submission are outside this loop.
async function cashPaymentReview(current, units, amount, to) {
  const deadline = performance.now() + 2000;
  let timer;
  const expired = new Promise(resolve => { timer = setTimeout(() => resolve(null), 2000); });
  try {
    let degraded = false;
    for (const delay of [0, 150, 350, 650]) {
      if (degraded) await Promise.race([new Promise(resolve => setTimeout(resolve, delay)), expired]);
      if (!current() || performance.now() >= deadline) return null;
      const pending = renderUsdBalance();
      const requested = _balanceRead;
      const result = await Promise.race([pending, expired]);
      if (!current() || performance.now() >= deadline) return null;
      if (_balancePaint > requested) continue;
      if (!result || result.read !== requested || result.read !== _balancePaint) return null;
      degraded = result.balance?.balance_verified === false && result.balance.verdict === 'degraded';
      if (degraded) continue;
      const hold = usdSendHold(amount, result.balance);
      if (hold) return {hold};
      const quote = await Promise.race([cashReviewTerms(result.balance, units, amount, to), expired]);
      if (!quote || !current() || performance.now() >= deadline) return null;
      if (result.read === _balancePaint) return {read:result.read, quote};
    }
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// The form, payment links and Max can use decimal or exponent notation. Check
// the original digits before converting to the core's eight-place number type.
function paymentDecimal(text) {
  const match = /^(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!match) return null;
  const fraction = match[2] || '';
  const digits = (match[1] + fraction).replace(/^0+/, '');
  const significant = digits.replace(/0+$/, '');
  const power = Number(match[3] || 0) - fraction.length + digits.length - significant.length;
  return significant && Number.isSafeInteger(power) ? { significant, power } : null;
}

// Divide the typed decimal and the price as integers. A floating quotient
// just below an exact unit used to remove a satoshi at the floor.
function dollarsToCoin(text, price, places) {
  if (!(Number(text) > 0) || !Number.isFinite(Number(text)) || !(price > 0) || !Number.isFinite(price)) return '';
  const usd = paymentDecimal(text), px = paymentDecimal(String(price));
  if (!usd || !px) return '';
  const scale = usd.power - px.power + places;
  const units = BigInt(usd.significant) * 10n ** BigInt(Math.max(0, scale)) /
    (BigInt(px.significant) * 10n ** BigInt(Math.max(0, -scale)));
  return atomicDecimal(units, places);
}

function paymentUnits(text) {
  const decimal = paymentDecimal(text);
  if (!decimal) return null;
  const { significant, power } = decimal;
  const zeros = 8 + power;
  if (zeros < 0 || significant.length + zeros > 16) return null;
  const units = Number(significant + '0'.repeat(zeros));
  return Number.isSafeInteger(units) && Math.round(Number(text) * 1e8) === units ? units : null;
}

function showAssetSubmission(st, result, expected, shown, reviewedPieces) {
  if (result?.verdict === 'REJECTED') {
    st.className = 'send-status err';
    st.textContent = result.detail || 'The wallet rejected this transfer.';
    return;
  }
  const pieces = result?.pieces === undefined ? 1 : result.pieces;
  const receipts = pieces === 1 && result?.recipient_cms === undefined ? [result?.recipient_cm] : result?.recipient_cms;
  if (result?.verdict !== 'PUBLISHED' || result.atomic !== expected || pieces !== reviewedPieces ||
      !Number.isSafeInteger(pieces) || pieces < 1 || !Array.isArray(receipts) || receipts.length !== pieces ||
      !receipts.every(id => typeof id === 'string' && /^[0-9a-f]{64}$/.test(id) && !/^0+$/.test(id)) ||
      new Set(receipts).size !== pieces || receipts[pieces - 1] !== result.recipient_cm) {
    st.className = 'send-status err';
    st.textContent = 'Transfer status uncertain. Do not resend. Check your history before making another payment.';
    return;
  }
  st.className = 'send-status';
  st.textContent = shown + ' submitted' + (pieces > 1 ? ' from ' + pieces + ' notes' : '') + ' · pending finality';
}

function queuedCashSubmission(r) {
  return walletReplyOk(r) && r.ok === true && r.queued === true && r.status === 'settling' &&
    typeof r.id === 'string' && /^[0-9a-f]{16}$/.test(r.id);
}

// The last spend selects the payment in the wallet's session log.
// Its acknowledgement cannot establish receipt by the payee.
function cashSubmission(r, units, quote) {
  const id = x => typeof x === 'string' && /^[0-9a-f]{64}$/i.test(x) && !/^0+$/.test(x);
  const fee = r?.inputs * Math.round(NETWORK_FEE_USD * 1e8);
  return walletReplyOk(r) && r.status === 'pending' && (!Object.hasOwn(r,'queued') || r.queued === false) &&
    id(r.tx_hash) && id(r.nullifier_hex) && id(r.recipient_cm) &&
    r.inputs === quote.pieces && fee === quote.max_fee_atomic && r.fee_usdm === fee / 1e8 &&
    r.sent_usdm === units / 1e8 && Number.isFinite(r.change_usdm) && r.change_usdm >= 0 &&
    (r.change_usdm === 0 || paymentUnits(String(r.change_usdm)) !== null);
}

async function doSend() {
  if (state.openingWallet) return;
  const {signal} = _activitySession;
  const btn = document.getElementById('btnSend');
  const st = document.getElementById('sendStatus');
  if (!applyPayUri()) return;
  const to = document.getElementById('sendTo').value.trim();
  const amountInput = document.getElementById('sendAmount');
  const amountText = amountInput.value;
  const amount = Number(amountText);
  if (!to) { st.className = 'send-status err'; st.textContent = 'Enter a recipient address.'; return; }
  if (!(amount > 0)) { st.className = 'send-status err'; st.textContent = 'Enter a positive amount.'; return; }
  const units = paymentUnits(amountText);
  if (units === null) {
    st.className = 'send-status err';
    st.textContent = 'Enter an exact amount with up to eight decimal places. Nothing was sent.';
    return;
  }
  // ⭐ SATOSHI: SAT rides the asset transfer door (`wallet_send_sat`); the core asks for approval naming the asset, amount and
  // recipient, picks one covering SAT note, and the recipient is credited when the block folds on every node.
  const sendAssetSel = document.getElementById('sendAsset');
  const asset = sendAssetSel?.value;
  const revision = _paymentRevision, network = state.net;
  const sameWallet = () => !signal.aborted && network === state.net;
  const current = () => sameWallet() && revision === _paymentRevision &&
    state.view === 'send' && sendAssetSel?.value === asset &&
    document.getElementById('sendTo').value.trim() === to && amountInput.value === amountText;
  const stillReviewed = () => {
    if (current()) return true;
    if (!sameWallet()) return false;
    st.className = 'send-status';
    st.textContent = 'Payment details changed. Review them again. Nothing was sent.';
    return false;
  };
  // ⭐ ASSET-FEE-SHOWN (lane o1, 2026-12-02): every payment pays its network fee in USDm, SAT, tokens and NFTs included (SAT-PRIV: the
  // fee stamp, `asset_send_fee_usdm` from the core). READ: both confirmations below said "Network fee: no USDm is spent", and a wallet
  // holding no USDm learned otherwise only after confirming. The fee is a line in dollars; with no USDm the send is refused here first.
  const assetFee = async (tag, atomic) => {
    try {
      const read = await renderUsdBalance();
      if (!stillReviewed()) return null;
      const b = read?.balance;
      const available = selectableAsset(b, tag === 'SAT' ? undefined : tag);
      if (available == null || read.read !== _balancePaint || atomic > available) {
        st.className = 'send-status err';
        st.textContent = 'Cannot verify enough spendable funds for this asset. Nothing was sent.';
        return null;
      }
      const unit = b?.asset_send_fee_usdm;
      if (Number.isFinite(unit) && unit > 0 && b.usdm === 0) {
        st.className = 'send-status err';
        st.textContent = 'The network fee is up to ' + usdExactText(unit) + ' per note. This wallet holds no USDm. Receive a little USDm first. Nothing was sent.';
        return null;
      }
      const q = await quotedAssetFee(b, tag, atomic);
      if (!stillReviewed()) return null;
      return q;
    } catch (_) {
      if (!stillReviewed()) return null;
      st.className = 'send-status err';
      st.textContent = 'Cannot verify the network fee. Check your spendable balance and try again. Nothing was sent.';
      return null;
    }
  };
  const feeLineOf = q => ({ label: 'Network fee (maximum)', usdAtomic: q.max_fee_atomic, exact: true,
    detail: 'Up to ' + (q.max_fee_atomic / 1e8).toFixed(8) + ' paid in USDm for ' + q.pieces + (q.pieces === 1 ? ' note' : ' notes') });
  // One submission can publish several notes. Loss of a reply does not
  // establish that none moved. Never leave that draft ready to repeat.
  const submitAsset = async (cmd, args, atomic, shown, quote) => {
    btn.disabled = true;
    st.className = 'send-status';
    st.textContent = 'Preparing the asset transfer…';
    try {
      const r = await walletCore(cmd, {to, ...args, max_fee_atomic:quote.max_fee_atomic});
      if (sameWallet()) showAssetSubmission(st, r, atomic, shown, quote.pieces);
    } catch (e) {
      if (!sameWallet()) return;
      st.className = 'send-status err';
      st.textContent = e?.notInApp ? 'Open the MoneroUSD app to send.' :
        'Some or all of this transfer may have gone through. Do not resend. Check your history and the recipient’s balance.';
    } finally {
      if (sameWallet()) {
        btn.disabled = false;
        if (current()) {
          document.getElementById('sendTo').value = '';
          const field = amtFieldOf(amountInput);
          amountInput.value = field.classList.contains('amt-nft') ? '1' : '';
          field.querySelector('.amt-usd').value = '';
          amtAlt(field);
          paintSendAvailable(null);
        }
        renderUsdBalance();
      }
    }
  };
  // ⭐ ANY-AMOUNT (2026-12-02): a token or an NFT the wallet holds, sent from this same screen (`wallet_send_asset`): any amount up to all
  // of it; the confirmation names the asset, the amount and the USDm fee; the core asks for approval naming them again
  if (sendAssetSel && sendAssetSel.value.startsWith('tag:')) {
    const opt = sendAssetSel.options[sendAssetSel.selectedIndex];
    const tag = sendAssetSel.value.slice(4), sym = (opt && opt.dataset.symbol) || 'asset', nft = !!(opt && opt.dataset.nft);
    if (nft && units !== 100000000) { st.className = 'send-status err'; st.textContent = 'Select one NFT.'; return; }
    const atomic = nft ? 1 : units;
    const shown = nft ? 'the ' + sym + ' NFT' : paymentPrincipalText(atomic) + ' ' + sym;
    const f = await assetFee(tag, atomic);
    if (!f || !stillReviewed()) return;
    if (!(await confirmCost({ signal, title: 'Send ' + shown, confirmLabel: 'Send',
      lines: [{ label: 'You send', usd: null, detail: shown + ' — ' + sym + ' has no dollar price on this chain', recipient:to }, feeLineOf(f)],
      warning: WARN_IRREVERSIBLE }))) return;
    if (!stillReviewed()) return;
    return submitAsset('wallet_send_asset', {asset_tag_hex:tag, atomic}, atomic, shown, f);
  }
  if (sendAssetSel && sendAssetSel.value === 'SAT') {
    // ⛔ EVERY COST IN DOLLARS (ADOPTABLE; WALLET-FEATURES-E2E 2026-11-28): the SAT sent is priced from the SAT market's last price
    // (the same quote the SAT page shows) and the coin's mark; with no market price yet the line says so in words, never blank
    let satUsd = null;
    try {
      const coin = satCoin();
      const [b, cu] = await Promise.all([walletCore('wallet_defi_book', { coin, quote_coin: 0, quote_sat: potDecimal(units) }), satCoinUsd(coin)]);
      if (b && cu && Number(b.quote_coin) > 0) satUsd = Number(b.quote_coin) * cu;
    } catch (_) { satUsd = null; }
    const f = await assetFee('SAT', units);
    if (!f || !stillReviewed()) return;
    const shown = paymentPrincipalText(units) + ' SAT';
    if (!(await confirmCost({ signal, title: 'Send ' + shown, confirmLabel: 'Send',
      lines: [{ label: 'You send', usd: satUsd, detail: shown + (satUsd == null ? ' — the SAT market has no price yet' : ' at the SAT market\'s last price'), recipient:to }, feeLineOf(f)],
      warning: WARN_IRREVERSIBLE }))) return;
    if (!stillReviewed()) return;
    return submitAsset('wallet_send_sat', {amount_sat:amount}, units, shown, f);
  }
  // A review belongs to one press on one form in one wallet. Never replay
  // an approval or carry it across navigation, identity changes or edits.
  if (asset !== 'USDM') { st.className = 'send-status err'; st.textContent = 'Select the asset to send.'; return; }
  st.textContent = 'Checking spendable balance…';
  let review;
  try {
    review = await cashPaymentReview(current, units, amount, to);
  } catch (err) {
    if (!current()) return;
    st.className = 'send-status err';
    st.textContent = 'Cannot verify the network fee. ' + String(err?.message || err || 'Check your spendable balance.');
    return;
  }
  if (!stillReviewed()) return;
  if (review?.hold) {
    st.className = 'send-status';
    st.textContent = review.hold;
    st.dataset.balanceHint = review.hold;
    return;
  }
  if (!review?.quote || review.read !== _balancePaint) {
    st.className = 'send-status err';
    st.textContent = 'The wallet could not verify a current balance and fee. Nothing was sent.';
    return;
  }
  const {quote} = review;
  // DB-373. The wallet core still requires its own approval for the
  // recipient and amount. A dialog here never authorizes a core transfer.
  st.textContent = '';
  if (!(await confirmCost({signal, title:'Send ' + usdAtomicText(units), confirmLabel:'Send',
    lines:quote.lines, warning:WARN_IRREVERSIBLE}))) return;
  if (!current()) return;
  btn.disabled = true; st.className = 'send-status'; st.textContent = '◌ Approve the payment in the system prompt — then proving + broadcasting…';
  const t0 = performance.now();
  const uncertain = reason => {
    if (!current()) return;
    st.className = 'send-status err';
    st.textContent = reason + ' Some or all of the payment may have gone through. Do not resend until you check Activity and confirm with the recipient.';
  };
  try {
    let r = await walletCore('wallet_send', { to, amount_usdm: amount, max_fee_atomic: quote.max_fee_atomic, support_fee_atomic: quote.support });
    if (!current()) return;
    // A crash can separate submission from saving the reply. A timeout or
    // interruption cannot prove that no part of this payment left the wallet.
    if (r?.queued) {
      if (!queuedCashSubmission(r)) return uncertain('Invalid queue receipt.');
      st.className = 'send-status';
      const tq = performance.now();
      while (performance.now() - tq < 15 * 60 * 1000) {
        st.textContent = '◌ Sending — proving your payment (' + Math.round((performance.now() - tq) / 1000) + ' s). It goes out by itself; keep MoneroUSD open until it shows as sent.';
        await new Promise((res) => setTimeout(res, 1000));
        if (!current()) return;
        let q = null;
        try { q = await walletCore('wallet_queued_sends'); } catch (_) { q = null; }
        if (!current()) return;
        if (q === null) continue;
        if (!walletReplyOk(q) || !Array.isArray(q.sends)) return uncertain('Cannot verify the payment queue.');
        const matches = q.sends.filter(e => e?.id === r.id);
        const e = matches[0];
        if (matches.length !== 1 || !walletReplyOk(e) || e.to !== to || e.atomic !== units)
          return uncertain('The queue does not match this payment.');
        if (e.state === 'queued' || e.state === 'sending') continue;
        if (e.state === 'interrupted') {
          st.className = 'send-status err';
          st.textContent = interruptedPaymentText(e.admitted ?? e.result?.admitted, String(units),
            String(quote.max_fee_atomic)) + ' ' + checkRecipient;
          return;
        }
        if (e.state !== 'sent') return uncertain('The wallet could not verify the payment.');
        if (e.max_fee_atomic !== quote.max_fee_atomic || e.support_fee_atomic !== quote.support ||
            !paymentAdmission(e.admitted, String(units), String(quote.max_fee_atomic))?.full)
          return uncertain('The saved payment does not match the reviewed amount and fees.');
        r = e.result;
        break;
      }
      if (r?.queued) return uncertain('Still waiting after 15 minutes. The wallet may continue sending.');
    }
    if (!cashSubmission(r, units, quote)) return uncertain('The payment receipt is incomplete or inconsistent.');
    const ms = Math.round(performance.now() - t0);
    const txh = r.tx_hash.slice(0, 12);
    st.className = 'send-status ok';
    const pending = r.inputs === 1 ? '✓ Broadcast (' + ms + 'ms) · pending · tx ' + txh + '… — confirming…' :
      'Broadcast from ' + r.inputs + ' notes · network fee ' + usdExactText(r.fee_usdm) + ' · pending confirmation';
    st.textContent = pending;
    document.getElementById('sendAmount').value = '';
    document.getElementById('sendTo').value = '';
    // Refresh the balance IN PLACE and re-render the DEBIT CARD balance (do NOT call loadSend — it re-renders +
    // wipes the status + resets to the Pay panel), so the card still LIVE-MIRRORS the new balance after paying.
    paintSendAvailable(null);
    const refreshAvail = renderUsdBalance;
    refreshAvail();
    // One receipt read drives Send and its tray item. A different final
    // payment of the same input can rule this payment out. An incomplete
    // receipt stays pending until the wallet has a conclusive observation.
    const check = chainCheck.send(r.nullifier_hex, r.inputs, units);
    {
      const spentLabel = r.inputs === 1 ? 'sender input spent' : r.inputs + ' inputs spent';
      trackPending('Send of ' + Number(amount).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' USDm', check, spentLabel);
      const t1 = performance.now();
      const watching = () => revision === _paymentRevision && network === state.net && state.view === 'send' && st.textContent === pending;
      const poll = async () => {
        if (!watching()) return;
        let verdict = null;
        try { verdict = await check(); } catch (_) {}
        if (!watching()) return;
        if (verdict?.refused) {
          st.className = 'send-status err';
          st.textContent = verdict.refused;
          refreshAvail();
          return;
        }
        if (verdict === 'landed') {
          const secs = ((performance.now() - t1) / 1000).toFixed(1);
          st.className = 'send-status ok';
          const detail = r.inputs === 1 ? 'tx ' + txh + '…' : 'network fee ' + usdExactText(r.fee_usdm);
          st.textContent = 'Broadcast · ' + spentLabel + ' in ' + secs + 's · ' + detail + ' · recipient finality unverified';
          refreshAvail();
          return;
        }
        // ⛔⛔⛔ THIS WAS A 30-SECOND WINDOW, AND IT IS WHY THE SENDER SAT AT "pending · confirming…" FOREVER.
        //
        // user 2026-08-11: "i see the send worked. The wallet just didnt update the tx as confirmed on the
        // sender side."  Exactly right — MEASURED the same day: the payment settled and the recipient's
        // wallet showed +100.00 USDm on the OTHER node, while the sender's status line still read
        // "pending · confirming…". The money had moved; only this poll had given up.
        //
        // `if (elapsed < 30000)` is a cap on how far the UI will look for its own confirmation. A tx that
        // confirms at 30.1s is then reported as unconfirmed for the rest of the session, with no error and
        // no way back — the UI states the OPPOSITE of the chain. Caps in any costume are banned here for
        // exactly this reason, and a confirmation cap makes the wallet lie about settled money.
        //
        // The DA layer is the ledger and the nullifier is there permanently, so there is no honest moment to
        // stop looking. Poll until it lands, easing the interval so a long wait costs little. The interval
        // grows; the search never ends.
        const elapsed = performance.now() - t1;
        const nextIn = elapsed < 10000 ? 1000 : (elapsed < 60000 ? 2000 : 5000);
        setTimeout(poll, nextIn);
      };
      setTimeout(poll, 900);
    }
  } catch (e) {
    if (!current()) return;
    if (!e?.notInApp && !/USER_DECLINED/.test(String(e?.message || e))) return uncertain(String(e?.message || e || 'Payment status unavailable.'));
    st.className = 'send-status err';
    st.textContent = 'Failed: ' + ((e && e.notInApp)
      ? 'open the MoneroUSD app to send.' : (e && (e.message || e)));
  } finally { if (sameWallet()) btn.disabled = false; }
}

// The Governance view's "Spendable: N SAT" — what this wallet can bond. A LIVE MIRROR (lane o1, 2026-11-30): it was read once on
// entering the view, so SAT that arrived while the person watched read 0 until they left the view and came back. MEASURED
// (ui-live-send-sat, Solstice run solcash5 20:2x): the wallet core held the 2 SAT notes it was sent, and the page showed
// "Spendable: 0 SAT" for the flow's whole 600 s wait. Read on entry and every 5 s while the view is on screen (beside the Wallet
// and Earn mirrors below): one local wallet_balance read and the cached SAT status, nothing of the validator set or proposals.
// One background read per card. An explicit read after submission must
// supersede an older snapshot that may still be in flight.
const governanceCards = new Map();
async function readGovernanceCard(command, background, paint) {
  const active = governanceCards.get(command);
  const revision = _paymentRevision, network = state.net, session = state.holdings;
  if (background && active?.revision === revision && active.session === session && active.network === network) return;
  const read = {revision, network, session};
  governanceCards.set(command, read);
  const snapshot = await walletCore(command).catch(() => null);
  if (governanceCards.get(command) !== read) return;
  governanceCards.delete(command);
  if (revision === _paymentRevision && network === state.net && session === state.holdings) return paint(snapshot);
}
function refreshBondAvail(background = false) {
  return readGovernanceCard('wallet_balance', background, renderBondAvail);
}
let governanceFunds = null;
function renderBondAvail(b) {
  const bavail = document.getElementById('bondAvail');
  if (!bavail) return;
  const value = confirmedWalletRead(b) && b.balance_verified === true && b.verdict === 'verified' &&
    bondUnits(b.spendable_sat_atomic) ? b.spendable_sat_atomic : '';
  bavail.dataset.atomic = value;
  bavail.textContent = 'Spendable: ' + (value ? bondAmount(value) : '—');
  const largest = b?.max_delegate_sat_atomic;
  governanceFunds = value ? { total:value,
    largest: bondUnits(largest) && BigInt(largest) <= BigInt(value) && (largest === '0') === (value === '0') ? largest : null
  } : null;
  document.getElementById('delegateLimit').textContent = 'Largest note available to delegate: ' +
    (governanceFunds?.largest ? bondAmount(largest) : '—');
  return governanceFunds;
}

// GOVERNANCE — read the open bicameral proposals + tallies LIVE; propose + validator-chamber vote.
let validatorPanelRead = 0;
async function loadGovernance(opts) {
  const revision = _paymentRevision;
  wireBondRewards(); wireRewardsBtc(); wireRemix(); // §BR-11: the "Bond my rewards" switch on the validator card
  wireDelegations(); // §BR-3 17.3: the Delegate SAT card
  // {keepStatus:true} from a post-bond refresh preserves the fresh bond confirmation; a tab-entry clears stale status.
  const bv = document.getElementById('bvStatus');
  if (bv && !opts?.keepStatus) { bv.textContent = ''; bv.className = 'send-status'; }
  const bst = document.getElementById('bondStatus');
  if (bst && !(opts && opts.keepStatus)) { bst.textContent = ''; bst.className = 'send-status'; }
  const ps = document.getElementById('propStatus');
  if (ps && !opts?.keepStatus && !governanceBusy) { ps.textContent = ''; ps.className = 'send-status'; }
  const setStat = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  // Spendable SAT drives what you can bond — validator bonds are SAT-only. A live mirror (`refreshBondAvail`).
  const version = ++validatorPanelRead, session = state.holdings, network = state.net;
  const rows = document.getElementById('govNetRows');
  rows.textContent = 'Reading the validator set…';
  // The public governance response omits reserve totals and the minimum.
  // The wallet gets the latter in atomic SAT on the validator's own row.
  const [v, ss] = await Promise.all([nodeRpc('/get_validator_bond_tree').catch(() => null),
    loadSatStatus().catch(() => null), refreshBondAvail()]);
  if (version !== validatorPanelRead || revision !== _paymentRevision || session !== state.holdings || network !== state.net) return;
  const count = governanceUnits(v?.validators) ? v.validators.toLocaleString() : '—';
  setStat('govValidators', count);
  const own = renderValidatorStatus(ss?.validator);
  const mine = ss?.reward_recipient?.mine;
  const known = typeof mine === 'boolean' && !ss.reward_recipient.error;
  setStat('satRewardLine', '⛏ Mining rewards → this wallet: ' + (!known ? '—' :
    mine ? 'yes · ' + ss.rewards_located + ' reward(s) found' : 'no'));
  const custody = ss?.validator?.exact?.custody;
  setStat('satCustodyLine', 'Custody weight: ' + (bondUnits(custody) ? bondAmount(custody) : '—') +
    (ss?.takeover_cost_sat != null ? ' · cost to buy 2/3 of custody: ' +
      Number(ss.takeover_cost_sat).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' SAT' : ''));
  const pool = ss?.miner_pool_per_block_usdm;
  setStat('minerPoolLine', '⛏ Miner pool: ' + (pool == null ? 'unknown — the node has not answered yet' :
    pool > 0 ? usdText(pool) + ' per block this week, paid to whoever mines it (on top of the SAT reward)' :
    'no payout this week yet (it fills from 10% of every network fee)'));
  rows.innerHTML = sanitizeHtml(settingsLine("This node's bond", own) +
    settingsLine('Mining rewards', !known ? '—' : mine ? 'sealed to this wallet (hold by default; bond is your choice)' : 'not this wallet') +
    settingsLine('Bonded validators', count));
  const read = ++governanceRead;
  const current = () => revision === _paymentRevision && read === governanceRead;
  const grows = document.getElementById('govRows');
  grows.textContent = 'Reading proposals…';
  try {
    const g = await governanceSnapshot();
    if (current()) renderProposals(g);
  } catch (_) {
    if (current()) grows.textContent = 'Open proposals unavailable.';
  }
}

let governanceBusy = null, governanceRead = 0;
const governanceUnits = n => Number.isSafeInteger(n) && n >= 0;
function proposalText({kind, value}) {
  const option = Array.from(document.getElementById('propKind').options).find(o => o.value === kind);
  const label = option?.textContent || kind;
  // ParamChange::kind_value packs the two u32 bounds into a single value.
  const display = kind === 'withdraw_fee_band'
    ? Math.floor(value / 2**32) + '–' + (value % 2**32) + ' bps' : String(value);
  return { label, display };
}
function proposalInput() {
  const kind = document.getElementById('propKind').value;
  const whole = id => {
    const text = document.getElementById(id).value;
    return /^(0|[1-9]\d*)$/.test(text) && governanceUnits(Number(text)) ? Number(text) : NaN;
  };
  let value = whole('propValue');
  if (!kind || !governanceUnits(value)) return null;
  if (kind === 'withdraw_fee_band') {
    const max = whole('propCeiling');
    if (!governanceUnits(max) || max < value || max > 0xffffffff) return null;
    value = value * 2**32 + max;
    if (!governanceUnits(value)) return null;
  } else if ((!value && kind !== 'stake_reward_apr_bps') ||
             (['mint_ratio_bps','stake_reward_apr_bps'].includes(kind) && value > 0xffffffff)) return null;
  return {kind, value};
}
// Rows normally omit status. Any explicit refusal or queued operation
// makes the result unusable, including between review and the vote.
function governanceReply(p, row = false) {
  return walletReplyOk(p) && (p.status === 'OK' || (row && !Object.hasOwn(p,'status'))) &&
    (!Object.hasOwn(p,'queued') || p.queued === false);
}
async function governanceSnapshot() {
  const g = await walletCore('wallet_governance');
  if (!governanceReply(g) || !Array.isArray(g.proposals)) throw Error('Unavailable proposals');
  const unique = new Map();
  for (const p of g.proposals) {
    if (typeof p?.id !== 'string' || !/^[0-9a-f]{64}$/.test(p.id)) continue;
    unique.set(p.id, unique.has(p.id) ? null : p);
  }
  return {...g, unique};
}
function matchingProposal(g, id, change) {
  const p = g.unique.get(id);
  return governanceReply(p,true) && governanceUnits(p.miner_tally) && p.kind === change.kind && p.value === change.value &&
    typeof p.kind === 'string' && !!p.kind && governanceUnits(p.value) && governanceUnits(p.validator_tally) ? p : null;
}
function renderProposals(g) {
  const grows = document.getElementById('govRows');
  if (!g.proposals.length) {
    grows.textContent = 'No open proposals. Anyone can propose a change below.';
    return;
  }
  // one chamber's progress toward the two thirds a change needs; the mark on the track is that line
  const chamber = function (name, share, text, passed) {
    return '<div class="gp-bar"><span class="gp-k">' + name + '</span><span class="gp-track"><i class="gp-fill' + (passed ? ' pass' : '') +
      '" style="width:' + Math.max(0, Math.min(100, Number(share) || 0)) + '%"></i><em class="gp-mark"></em></span><span class="gp-v">' + escapeHtml(text) + '</span></div>';
  };
  function tallyRow(name, tally, total) {
    if (!governanceUnits(total) || !total) {
      return '<div class="gp-bar"><span class="gp-k">' + name + '</span><span class="gp-v gp-v-wide">' +
        (governanceUnits(tally) ? tally.toLocaleString() : 'Unavailable') + '</span></div>';
    }
    if (!governanceUnits(tally)) return chamber(name, 0, 'Unavailable', false);
    const pct = Math.round(tally * 100 / total);
    return chamber(name, pct, pct + '% · ' + tally.toLocaleString() + ' of ' + total.toLocaleString(),
      BigInt(tally) * 3n >= BigInt(total) * 2n);
  }
  grows.innerHTML = sanitizeHtml(g.proposals.map(p => {
    if (!matchingProposal(g, p?.id, p)) return '<div class="gp">Proposal details unavailable.</div>';
    const {label, display} = proposalText(p);
    return '<div class="gp"><div class="gp-top"><b class="gp-name">' + escapeHtml(label) +
      '</b><span class="gp-to">→ ' + escapeHtml(display) + '</span>' +
      '<button class="btn btn-primary gov-vote" data-pid="' + p.id + '">Vote</button></div>' +
      tallyRow('Validators', p.validator_tally, g.validator_total) + tallyRow('Miners', p.miner_tally, g.miner_total) + '</div>';
  }).join(''));
  grows.querySelectorAll('.gov-vote').forEach(button => {
    const p = g.unique.get(button.dataset.pid);
    button.addEventListener('click', () => reviewGovernance(p));
  });
}

// A response is only the attached node's report. Read the same change back
// before showing it as listed or reporting an observed change in the tally.
async function reviewGovernance(proposal) {
  if (governanceBusy || state.view !== 'governance' || state.openingWallet) return;
  const status = document.getElementById('propStatus'), revision = _paymentRevision, network = state.net;
  let ticket = null;
  const session = state.holdings;
  const current = () => revision === _paymentRevision && network === state.net && session === state.holdings &&
    state.view === 'governance' && !state.openingWallet && governanceBusy === ticket;
  const tell = (text, style = '') => {
    if (!current()) return;
    status.textContent = text;
    status.className = 'send-status' + (style ? ' ' + style : '');
  };
  const change = proposal || proposalInput();
  if (!change) return tell('Enter a whole number in range. The fee floor cannot exceed the ceiling.', 'err');
  const {kind, value} = change, {label, display} = proposalText(change);
  const unchanged = () => { const input = proposalInput(); return input?.kind === kind && input.value === value; };
  governanceBusy = ticket = {};
  tell('');
  try {
    const approved = await confirmCost({
      title: proposal ? 'Sign validator vote' : 'Create proposal',
      lines: [{label:'Network fee', usd:0, detail:label + ' → ' + display + (proposal ? ' · Proposal ' + proposal.id : '')}],
      warning: proposal ? 'You will sign a public vote for this change. Check the proposal ID before signing.'
        : 'This publishes a proposal. Both chambers must approve it before it can take effect.',
      confirmLabel: proposal ? 'Sign vote' : 'Create proposal'
    });
    if (!approved || !current()) return;
    let before;
    if (proposal) {
      before = matchingProposal(await governanceSnapshot(), proposal.id, change);
      if (!current()) return;
      if (!before) return tell('Proposal changed or unavailable. Vote not sent.', 'err');
    } else if (!unchanged()) return tell('Details changed. Review the new value.', 'err');
    tell(proposal ? 'Submitting vote…' : 'Submitting proposal…');
    const reply = proposal ? await walletCore('wallet_gov_vote', {proposal_id:proposal.id, kind, value:String(value)})
      : await walletCore('wallet_propose', {kind, value:String(value)});
    if (!current()) return;
    if (!governanceReply(reply) ||
        (Object.hasOwn(reply,'fee_atomic') && ![0,'0'].includes(reply.fee_atomic)) ||
        (proposal && Object.hasOwn(reply,'proposal_id') && reply.proposal_id !== proposal.id)) {
      return tell('Could not verify the request and zero fee. Check governance before retrying.', 'err');
    }
    if (proposal && (reply.recorded !== true || !governanceUnits(reply.weight) || !reply.weight)) {
      return tell(reply.recorded === false ? 'The node did not record a new vote.' : 'Vote weight unverified.', 'err');
    }
    const g = await governanceSnapshot();
    if (!current()) return;
    governanceRead++;
    renderProposals(g);
    const id = proposal ? proposal.id : reply.proposal_id;
    const after = matchingProposal(g, id, change);
    if (!after || (proposal && after.validator_tally - before.validator_tally !== reply.weight)) {
      return tell('The node replied, but the change could not be verified. Check governance before retrying.', 'err');
    }
    if (proposal) return tell('Vote recorded by this node · weight ' + reply.weight.toLocaleString() + ' · ' + id, 'ok');
    if (unchanged()) {
      document.getElementById('propValue').value = '';
      document.getElementById('propCeiling').value = '';
    }
    tell('Proposal listed by this node · ' + id, 'ok');
  } catch (_) {
    tell('Could not verify the request. Check governance before retrying.', 'err');
  } finally {
    if (governanceBusy === ticket) governanceBusy = null;
  }
}
// BUY — a SIMPLE atomic swap with a PERSISTENT, live-tracked record: the swap gets a locateable swap_id + a
// bidirectional stage tracker, is never lost (persisted), and shows in Swap history + Recent activity.
const SWAP_STAGES = [
  { label: 'Swap created', sub: 'id issued' },
  { label: 'Reserve ready', sub: 'quorum + address' },
  { label: 'You deposit', sub: 'send BTC/XMR' },
  { label: 'USDm minted', sub: 'lands in wallet' },
];
// How many stages are complete for a given status (1..4). The "moving" stage is the next one after that.
function swapStage(status) {
  return ({ awaiting_reserve: 1, awaiting_deposit: 2, deposit_detected: 3, minting: 3, gathering_quorum: 3, published: 3, minted: 4 })[status] || 1;
}
function swapTrackerHtml(status) {
  const active = swapStage(status);
  const steps = SWAP_STAGES.map((s, i) => {
    const done = i < active;
    const now = i === active && status !== 'minted';
    return `<div class="swap-step${done ? ' done' : ''}${now ? ' now' : ''}">` +
      `<span class="swap-dot">${done ? '✓' : i + 1}</span>` +
      `<span class="swap-step-label">${s.label}</span>` +
      `<span class="swap-step-sub">${s.sub}</span></div>`;
  }).join('');
  const pct = Math.min(active, SWAP_STAGES.length - 1) / (SWAP_STAGES.length - 1) * 100;
  return `<div class="swap-tracker"><div class="swap-track-fill" style="width:${pct}%"></div>${steps}</div>`;
}

// The furthest stage the LIVE on-chain poll has observed for the active swap (monotonic — a transient failed
// deposit lookup never rewinds the timeline). Reset when a new swap becomes active. This is what advances the
// tracker to "deposit seen" the instant the deposit hits the mempool, without waiting for the persisted status.
let _liveSwapStage = 0;
let _liveSwapId = null;

// Turn the timeline steps green LIVE by updating the existing `.swap-step` / `.swap-dot` / `.swap-track-fill`
// nodes IN PLACE — never rebuilding the card's innerHTML. That keeps the page from re-laying-out on every 3s
// poll, so the user's scroll position is preserved and the wallet never "sticks" mid-Buy. `active` = the number
// of completed stages (1..4); step i is green(done) when i < active, orange(now) when i === active.
function advanceSwapTracker(active, status) {
  const tracker = document.querySelector('#buyRows .swap-tracker');
  if (!tracker) return;
  tracker.querySelectorAll('.swap-step').forEach((el, i) => {
    const done = i < active;
    const now = i === active && status !== 'minted';
    el.classList.toggle('done', done);
    el.classList.toggle('now', now);
    const dot = el.querySelector('.swap-dot');
    if (dot) dot.textContent = done ? '✓' : String(i + 1);
  });
  const fill = tracker.querySelector('.swap-track-fill');
  if (fill) fill.style.width = Math.min(active, SWAP_STAGES.length - 1) / (SWAP_STAGES.length - 1) * 100 + '%';
}

// Render the tracked-swap card: swap_id (copyable), the live stage tracker, then the deposit address (once a
// reserve quorum exists) or an honest "reserve forming" note — but ALWAYS with the saved swap_id so it's locateable.
// Buy and SAT display the saved quote, including the sweep fee. The numeric
// field is retained for older callers and must agree at its own precision.
function exactDeposit(q, coin) {
  const d = q.deposit_quote;
  if (!d || typeof coin !== 'string' || !coin || q.asset !== coin || d.asset !== coin ||
      !validPaymentAmount(d.atomic) || Number(d.atomic) !== q.deposit_atomic ||
      !Number.isInteger(d.decimals) || d.decimals < 0 || d.decimals > 19) return null;
  const row = satCoinRow(coin);
  if (row && row.decimals !== d.decimals) return null;
  return atomicDecimal(d.atomic, d.decimals) + ' ' + coin;
}
function needsExternalDeposit(q) {
  const seen = _liveSwapId === q.swap_id && _liveSwapStage >= 3;
  return q.status === 'awaiting_deposit' && q.reserve_ready !== false && !seen &&
    !q.funded_txid && q.xmr_way_back?.reclaim_atomic == null &&
    typeof q.deposit_address === 'string' && q.deposit_address.trim().length > 0;
}
let _lastSwapSig = null;
function verifiedSwapCredit(q) {
  const {status,...details} = q;
  return status === 'minted' && confirmedWalletRead(details) && q.reclaim == null && q.coin_atomic == null && q.credit_final === true &&
    Number.isSafeInteger(q.mint_height) && q.mint_height > 0 && validPaymentAmount(q.credit_atomic) &&
    Number(potDecimal(q.credit_atomic)) === q.usdm_out;
}
function trackerStatus(q) {
  return q.status === 'minted' && !verifiedSwapCredit(q) ? 'published' : q.status;
}
function renderSwapCard(q) {
  const rows = document.getElementById('buyRows');
  if (!rows) return;
  // Anti-flicker: the 3s live poll re-calls this every tick. Only rebuild (and re-fetch the QR) when the
  // RENDERED state actually changed — otherwise the innerHTML rebuild + async QR re-inject flash the card.
  const st = q.status || 'awaiting_reserve';
  const deposit = exactDeposit(q, q.asset);
  const payable = deposit && needsExternalDeposit(q);
  const credit = verifiedSwapCredit(q);
  const sig = JSON.stringify([deposit, !!payable, q.asset, q.usdm_out, q.pay_usd, q.coin_atomic, credit, q.mint_height, q.credit_atomic]) + '|' +
    (q.swap_id || '') + '|' + (q.status || '') + '|' + (q.deposit_address || '') + '|' + (q.threshold || '') + '|' + (q.validators || '') + '|' + (q.then_pay ? q.then_pay.status : '') +
    // ⭐ A-F246: a redeem under way re-renders as each of its parts moves
    '|' + (q.redeem ? (q.redeem.pieces || []).map((c) => c.status).join(',') : '');
  if (sig === _lastSwapSig && rows.querySelector('.swap-idbar')) return;
  _lastSwapSig = sig;
  const backing = q.backing_pct ?? (Number(q.pay_usd) / Number(q.usdm_out) * 100);
  const reserve = !q.coin_atomic && Number.isFinite(backing) ? ' · ' + Number(backing.toFixed(2)) + '% reserve' : '';
  const summary =
    settingsLine('Purchase amount', q.coin_atomic != null ? 'Coin deposit for your order' : Number(q.usdm_out).toLocaleString(undefined, {maximumFractionDigits:8}) + ' USDm') +
    settingsLine((payable ? 'You deposit' : 'Quoted deposit') + reserve,
      deposit ? escapeHtml(deposit) + (payable ? ' — send exactly this amount' : '') : 'Exact amount unavailable. Do not send funds.');
  let html =
    `<div class="swap-idbar"><span>Swap <b>${escapeHtml(q.swap_id)}</b></span><button class="swap-copy" id="btnCopySwapId">Copy ID</button>` +
    ((st !== 'minted' && st !== 'redeemed') ? `<button class="swap-cancel" id="btnCancelSwap" title="Delete this open swap">Cancel</button>` : '') +
    `</div>` +
    swapTrackerHtml(trackerStatus(q));
  if (st === 'redeemed') {
    // ⭐ A-F246: the wallet reads `redeemed` only once the chain burned every part of the redeem (wallet_swap_status)
    html += summary + '<div class="card-note">✓ Redeemed — USDm burned on the chain. ' + escapeHtml(q.asset) + ' payout unverified.</div>' +
      (q.redeem ? cashOutPlanHtml(q.redeem, { onCard: true }) : '');
  } else if (st === 'minted' && q.redeem) {
    // ⭐ A-F246 (lane eco, 2026-12-07): a redeem under way, told as it stands — each part set aside, its private claim sent, then
    // burned at its batch. The steps run on the wallet's own runner whatever screen is open; nothing here waits on this page.
    html += summary + '<div class="card-note">Redeeming — ' + Number(q.usdm_out).toLocaleString() + ' USDm is set aside part by part; each part burns at its batch and the custody set pays your ' + escapeHtml(q.asset) + '. You can leave this screen; keep the app open until every part shows its private claim sent.</div>' +
      cashOutPlanHtml(q.redeem, { onCard: true }) + '<div id="redeemMsg"></div>';
  } else if (st === 'minted' && !credit) {
    html += summary + '<div id="buyCreditStatus" role="status" class="card-note">' + (q.coin_atomic != null ? 'Mint recorded. Check the linked order for delivery.' :
      'USDm credit unverified. Checking the final receipt for this swap. Do not deposit again.') + '</div>';
  } else if (credit && q.then_pay) {
    html += summary + '<div id="buyCreditStatus" role="status" class="card-note">USDm credit final. The onward payout is tracked separately.</div>';
  } else if (credit) {
    html += summary + '<div id="buyCreditStatus" role="status" class="card-note swap-ok">✓ Minted — ' + potDecimal(q.credit_atomic) + ' USDm final in your wallet. To sell USDm back to ' + escapeHtml(q.asset) + ', switch to the <b>Sell</b> tab.</div>' +
      // ⭐ REDEEM (wallet_redeem_swap, user 2026-11-29 "the real ecosystem testnet gate that doesnt miss any wallet features"): this
      // swap's USDm burned and its deposit paid back to an address of the person's own, from the card that minted it — the same
      // burn-verified peg-out a Sell runs, named for this swap. The address is typed here; the confirmation prices it in dollars.
      '<div class="field-label" style="margin-top:12px">Redeem this swap by burning ' + potDecimal(q.credit_atomic) + ' USDm for ' + escapeHtml(q.asset) + '</div>' +
      '<textarea class="addr-input" id="redeemTo" rows="2" spellcheck="false" placeholder="Your ' + escapeHtml(q.asset === 'XMR' ? 'Monero' : 'Bitcoin') + ' address to receive the coin"></textarea>' +
      '<button class="btn btn-ghost full" id="btnRedeemSwap">Redeem to ' + escapeHtml(q.asset) + '</button><div id="redeemMsg"></div>';
  } else if (payable) {
    html +=
      '<div class="field-label" style="margin-top:12px">Send your ' + escapeHtml(q.asset) + ' to this reserve address</div>' +
      '<div class="dep-qr" id="buyDepQr" title="Scan to pay from your ' + escapeHtml(q.asset) + ' wallet"></div>' +
      '<pre class="addr-box" id="buyDepAddr">' + escapeHtml(q.deposit_address) + '</pre>' +
      '<button class="btn btn-ghost full" id="btnCopyDep">Copy address</button>' +
      '<div class="dep-explorer" id="buyDepExplorer"></div>' +
      summary +
      settingsLine('Reserve quorum', Number(q.threshold) + '-of-' + Number(q.validators) + ' bonded validators') +
      '<div class="card-note">Send your ' + q.asset + ' to the reserve address above. Each bonded validator independently watches the ' + escapeHtml(q.asset) + ' chain; the moment your deposit confirms on-chain, the ≥2/3 threshold authorizes the mint and USDm lands in your wallet — no single party controls it, and nothing mints before your deposit is confirmed.</div>';
  } else {
    html += summary;
    if (st === 'awaiting_reserve') html += '<div class="card-note">The PQ-FROST reserve quorum is still forming — this swap (<b>' + q.swap_id + '</b>) is saved and moves to “awaiting deposit” automatically the moment validators bond the reserve. Nothing is lost; watch it live above or in Swap history.</div>';
  }
  // §BR-2: a co-signed Bitcoin deposit is the user's own until it mints — the refund leaf opens to their key alone after
  // one week (1,008 Bitcoin blocks), whatever the custody quorum does.
  // ⭐ A-F244: a Monero deposit carries its way back from the moment its address is made (`xmr_way_back`: the address commits to
  // the person's own subaddress), so it can be taken back at any time before it mints. The way back is read from the swap row,
  // never a ticker: a row with a depositor key has the Bitcoin refund leaf, a row with a Monero way back has the reclaim.
  const wayBackXmr = q.xmr_way_back || null;
  const reclaimAsked = !!(wayBackXmr && wayBackXmr.reclaim_atomic != null);
  const coinWord = AMT_NAMES[q.asset] || escapeHtml(String(q.asset));
  if ((q.depositor_index != null || wayBackXmr) && !['minted', 'redeemed', 'reclaimed'].includes(st)) {
    if (reclaimAsked) {
      html += '<div class="card-note">Reclaim requested. Refund unverified. Check your ' + coinWord + ' holding for the return.</div>';
    } else {
      const when = wayBackXmr
        ? 'you can take your ' + coinWord + ' back to your own wallet at any time — the deposit address itself commits to where it goes back, so nobody can send it anywhere else.'
        : 'you can take your ' + coinWord + ' back yourself one week after it confirms (1,008 Bitcoin blocks) — nobody can stop you.';
      html += '<div class="card-note">' + (st === 'cancelled' ? 'This swap is cancelled and will not mint. ' : '') + 'If your deposit does not mint, ' + when + '</div>' +
        '<button class="btn btn-ghost full" id="btnReclaimDeposit">Reclaim my ' + coinWord + '</button><div id="reclaimMsg"></div>';
    }
  }
  // ⭐ a coin swap's second leg: where the minted USDm goes, and how far it has got
  if (q.then_pay) {
    const tp = q.then_pay, coin = tp.asset === 'XMR' ? 'Monero' : 'Bitcoin', ts = String(tp.status || 'pending');
    const to = tp.payout_to ? escapeHtml(String(tp.payout_to).slice(0, 14)) + '…' : 'your vault';
    html += '<div class="card-note">' + (ts === 'recorded' ? 'Cash-out plan recorded for ' + coin + ' at ' + to + '. Payout unverified. Follow it under Sell.'
      : ts === 'sent' ? 'Payout unverified — your USDm is cashing out to ' + coin + ' at ' + to + ' (follow it under Sell)'
      : ts.startsWith('failed') ? '⚠ ' + escapeHtml(ts.slice(8)) : ts === 'sending' ? 'Starting the ' + coin + ' cash-out…'
      : 'Waiting for this swap’s final USDm credit and cash-out plan for ' + coin + ' at ' + to + '.') + '</div>';
  }
  if (st === 'reclaimed') {
    html += '<div class="card-note">Reclaim recorded · refund unverified. Check your ' + coinWord +
      ' balance before treating this deposit as returned.</div>';
  }
  rows.innerHTML = sanitizeHtml(html);
  const rcl = document.getElementById('btnReclaimDeposit');
  if (rcl) rcl.onclick = () => doReclaimDeposit(q);
  const rdm = document.getElementById('btnRedeemSwap');
  if (rdm) rdm.onclick = () => doRedeemSwap(q);
  // Robust copy — works on the FIRST click even if the async clipboard API is unavailable in the webview
  // (falls back to a hidden-textarea execCommand copy), so "copy didn't work first click" can't happen.
  const copyText = (text) => {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).catch(() => {}); }
    } catch (_) {}
    try {
      const ta = document.createElement('textarea');
      ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); document.body.removeChild(ta);
    } catch (_) {}
  };
  const cid = document.getElementById('btnCopySwapId');
  if (cid) cid.onclick = () => { copyText(q.swap_id); cid.textContent = 'Copied ✓'; };
  // Cancel + delete an OPEN swap (minted/redeemed swaps show no Cancel — they already moved real value on-chain).
  const cx = document.getElementById('btnCancelSwap');
  if (cx) cx.onclick = async () => {
    // INLINE two-click confirm — native window.confirm/alert are unreliable in the Tauri webview. First click ARMS
    // (button turns solid red "Confirm delete?"); a second click within 4s deletes; otherwise it disarms. This
    // guards against an accidental one-click delete with no blocking dialog.
    if (cx.dataset.armed !== '1') {
      cx.dataset.armed = '1';
      cx.textContent = 'Confirm delete?';
      cx.classList.add('armed');
      cx._disarm = setTimeout(() => { cx.dataset.armed = '0'; cx.textContent = 'Cancel'; cx.classList.remove('armed'); }, 4000);
      return;
    }
    clearTimeout(cx._disarm);
    cx.disabled = true; cx.textContent = 'Cancelling…';
    try {
      await walletCore('wallet_cancel_swap', { swap_id: q.swap_id });
      stopSwapPoll();
      state.activeSwap = null;
      _lastSwapSig = '';                       // reset the anti-flicker signature so the next swap re-renders
      const r2 = document.getElementById('buyRows');
      if (r2) r2.innerHTML = '';               // remove the on-screen swap card
      renderSwapHistory();                     // refresh Swap history — the row is gone
    } catch (e) {
      cx.disabled = false; cx.dataset.armed = '0'; cx.classList.remove('armed'); cx.textContent = 'Cancel';
      console.error('[swap] cancel failed', e);
    }
  };
  const cd = document.getElementById('btnCopyDep');
  if (cd) cd.onclick = () => { copyText(q.deposit_address); cd.textContent = 'Copied ✓'; };
  // NO manual "confirm deposit" — USDm mints ONLY when the bonded validators independently confirm the real
  // deposit on the external chain (wallet_swap_status polls the node, which watches the BTC/XMR chain). The
  // deposit-watch line above reflects that live pending state until the on-chain confirmation fires the mint.
  // Real, phone-scannable deposit QR (BIP21 `bitcoin:` / `monero:` URI) + a block-explorer link for the address.
  if (payable) {
    const addr = q.deposit_address;
    const isBtc = String(q.asset || '').toUpperCase() === 'BTC';
    const uri = (isBtc ? 'bitcoin:' : 'monero:') + addr; // scannable to pay from a BTC/XMR wallet
    const qrBox = document.getElementById('buyDepQr');
    walletCore('wallet_qr_svg', { data: uri })
      .then((svg) => { if (qrBox?.isConnected) qrBox.innerHTML = sanitizeHtml(svg); })
      .catch(() => {});
    const ex = document.getElementById('buyDepExplorer');
    if (ex) {
      let url = '';
      if (isBtc) url = 'https://mempool.space/' + (addr.startsWith('tb1') ? 'testnet4/' : '') + 'address/' + addr; // testnet4 = the chain btc_watch actually watches
      else if (addr.length > 0) url = 'https://www.exploremonero.com/receiver/' + addr; // XMR: scan-to-pay wallet view
      if (url) {
        // Tauri webviews don't follow target="_blank" — hand the external explorer URL to the OS opener command.
        ex.innerHTML = '<a href="#" class="explorer-link">View this ' + escapeHtml(q.asset) + ' address on a block explorer ↗</a>';
        const a = ex.querySelector('a.explorer-link');
        if (a) a.onclick = (e) => { e.preventDefault(); walletCore('wallet_open_url', { url: url }).catch(() => {}); };
      }
    }
  }
}

// LIVE bidirectional tracking: poll wallet_swap_status so the stage MOVES on screen as the backend advances it.
let _swapPoll = null;
let _swapRead = 0, _historyRead = 0;
let _lastPolledStatus = null; // last swap status the poll rendered — gates the heavy balance/history re-render
function stopSwapPoll() {
  _swapRead++;
  if (_swapPoll != null) clearTimeout(_swapPoll);
  _swapPoll = null;
}
// A cancelled timer can already be waiting for a reply. Keep control of the
// card with its current selection, even when the same order is reopened.
function swapSelection(id) {
  const read = _swapRead, session = _activitySession, net = state.net;
  return () => read === _swapRead && session === _activitySession && net === state.net &&
    state.view === 'buy' && state.activeSwap === id;
}
async function selectedSwap(id) {
  const rec = await walletCore('wallet_swap_status', { swap_id: id });
  if (!id || rec?.swap_id !== id) throw new Error('Waiting for this swap’s receipt.');
  return rec;
}
// CHAIN-AWARE seed switch: restoring a seed or creating a wallet = a brand-new identity (and possibly a different
// chain). DROP every in-memory swap-tracker so no prior wallet's live poll or rendered stage can carry into the new
// wallet's view. Balance / activity / history are re-read fresh from the now per-(seed,chain)-scoped backend on
// openHome(), so a switch is a clean slate on BOTH ends — never a cross-seed / cross-chain flash.
// Reject outstanding balance replies before showing a new wallet on this device.
function resetBalanceView() {
  _activitySession.abort();
  _activitySession = new AbortController();
  if (typeof resetGoodsSession === 'function') resetGoodsSession();
  state.openingWallet = false;
  for (const item of _tray.splice(0)) item.el?.remove();
  validatorPanelRead++;
  renderValidatorStatus(null);
  window.renderValidatorWeights?.(null);
  for (const id of ['govNetRows','govValidators','satRewardLine','satCustodyLine','minerPoolLine']) {
    const line = document.getElementById(id);
    if (line) line.textContent = '—';
  }
  for (const id of ['bondStatus','bvStatus']) {
    const status = document.getElementById(id);
    if (status) { status.textContent = ''; status.className = 'send-status'; }
  }
  const bond = document.getElementById('bondAmount');
  if (bond) bond.value = '';
  renderBondAvail(null);
  for (const id of ['walletActivityPeek', 'activityList', 'walletRecovery', 'activityRecovery']) {
    const box = document.getElementById(id);
    if (box) { box.replaceChildren(); delete box.dataset.emptyHtml; }
  }
  state.satRewards = { total: 0, shown: 0, at: 0, busy: false };
  tickSatRewards();
  document.getElementById('homeBalance').textContent = '—';
  document.getElementById('dcBal').textContent = '—';
  _balancePaint = ++_balanceRead;
  renderHeldAssets(null);
  document.getElementById('sendAsset').value = 'USDM';
  syncSendAssets(null);
  setSendAsset();
  paintSendAvailable(null);
  document.getElementById('homeBalanceSub').textContent = 'Checking balance…';
  document.getElementById('homeTotalNote').textContent = '';
  _totalParts.clear(); { const t = document.getElementById('homeTotal'); if (t) t.textContent = '$—'; }
  document.getElementById('sendTo').value = '';
  const st = document.getElementById('sendStatus');
  st.textContent = '';
  st.className = 'send-status';
  delete st.dataset.balanceHint;
  const btn = document.getElementById('btnSend');
  delete btn.dataset.busy;
  btn.disabled = false;
  const max = document.querySelector('#sendAmountField .amt-max');
  max.disabled = false;
  max.classList.remove('busy');
}
function resetWalletSessionState() {
  const support = document.getElementById('settingsSupportToggle');
  support.onclick = null;
  support.disabled = true;
  support.choiceSession = undefined;
  support.textContent = 'Checking…';
  document.getElementById('settingsSupportState').textContent = 'Checking…';
  document.getElementById('settingsSupportHint').textContent = '';
  governanceRead++;
  governanceBusy = null;
  document.getElementById('govRows').replaceChildren();
  for (const id of ['propValue','propCeiling']) document.getElementById(id).value = '';
  const status = document.getElementById('propStatus');
  if (status) { status.textContent = ''; status.className = 'send-status'; }
  resetNativeHoldings();
  resetBalanceView();
  stopSwapPoll();
  _historyRead++;
  _lastSwapSig = null;
  for (const id of ['buyRows', 'swapHistory']) document.getElementById(id)?.replaceChildren();
  _liveSwapId = null; _liveSwapStage = 0; _lastPolledStatus = null; state.activeSwap = null;
  const list = document.getElementById('activityList');
  if (list) list.innerHTML = '<div class="activity-empty">Scanning your notes…</div>';
}
function startSwapPoll(swapId) {
  stopSwapPoll();
  const current = swapSelection(swapId);
  // Reset the monotonic live-stage only when switching to a DIFFERENT swap (so re-entering the same swap keeps
  // its already-observed "deposit seen" progress instead of briefly rewinding the timeline).
  if (swapId !== _liveSwapId) { _liveSwapId = swapId; _liveSwapStage = 0; _lastPolledStatus = null; }
  const tick = async () => {
    if (!current()) return;
    try {
      // Honest auto-mint: ask the node whether the REAL deposit confirmed on-chain; it mints ONLY when it has.
      // The deposit-status read is O(1) instant (node-side self-maintaining cache), so this no longer stalls.
      const m = await walletCore('wallet_try_mint', { swap_id: swapId }).catch(() => null);
      if (!current()) return;
      // LIVE front↔back mirror of the on-chain deposit — drive the TIMELINE (turn the steps green), never a text
      // banner. The moment the deposit is SEEN in the mempool (pending) OR confirmed, advance to stage 3 so the
      // "You deposit" step goes green ✓ and "USDm minted" lights up. Monotonic (Math.max) so a transient failed
      // lookup can't rewind the tracker mid-poll.
      if (m && m.minted === false && m.reason !== 'reserve_forming') {
        const conf = Number(m.confirmed_sats || 0), pend = Number(m.pending_sats || 0), min = Number(m.min_sats || 0);
        if (pend > 0 || (min > 0 && conf >= min)) _liveSwapStage = Math.max(_liveSwapStage, 3);
      }
      const rec = await selectedSwap(swapId);
      if (!current()) return;
      renderSwapCard(rec); // guarded — only rebuilds innerHTML when the rendered state actually changed
      // Surgically advance the timeline (updates step classes in place → NEVER rebuilds the card, so scroll is
      // preserved). Base stage = the persisted status; the live mempool observation can push it one step further.
      const stage = trackerStatus(rec);
      advanceSwapTracker(Math.max(swapStage(stage), _liveSwapStage), stage);
      // PERF: only re-render the HEAVY lists (balance + swap history rebuild their innerHTML) when the swap STATUS
      // actually changed — not on every idle tick. Rebuilding them every ~1.2s was a re-render storm that thrashed
      // layout and made the page scroll janky mid-Buy. The status only changes on real progress (deposit seen /
      // minted), which is exactly when the headline total + history need a refresh.
      if (stage !== _lastPolledStatus) {
        _lastPolledStatus = stage;
        renderBalance();
        renderSwapHistory();
      }
      // ⭐ A-F246: a minted swap with a redeem under way stays followed until the chain burned every part
      // A recorded reclaim ends the order poll. The coin's return is a separate observation.
      if ((rec.status === 'minted' && (verifiedSwapCredit(rec) || rec.coin_atomic != null) && !rec.redeem &&
            rec.then_pay?.status !== 'pending') ||
          rec.status === 'redeemed' || rec.status === 'reclaimed') { renderBalance(); stopSwapPoll(); return; }
    } catch (_) {}
    // Idle cadence: the deposit-status is instant-cached node-side, so there is no need to hammer — a calmer
    // 2.5s poll keeps the mirror live while leaving the main thread free for smooth scrolling.
    if (current()) _swapPoll = setTimeout(tick, 2500);
  };
  _swapPoll = setTimeout(tick, 2500);
}

// §BR-2 RECLAIM — the dollars-first quote, then the depositor's own refund signature over the week-old coin. Honest when the
// refund is not open yet (the blocks left, in days), and never a press that can lose funds without the warning first.
function reclaimReview(order, q, price) {
  const asset = order.asset, name = AMT_NAMES[asset] || asset;
  const invalid = new Error('Cannot verify this refund quote. Nothing was submitted.');
  if (!q || q.swap_id !== order.swap_id || q.asset !== asset || !Number.isSafeInteger(q.opens_in_blocks) ||
      q.opens_in_blocks < 0 || !asset) throw invalid;
  const title = 'Reclaim your ' + name + ' deposit';
  const swap = 'Swap ' + order.swap_id + '. ';
  const same = r => r?.swap_id === order.swap_id && r.asset === asset;
  if (order.xmr_way_back) {
    const amount = q.amount_atomic, fee = q.fee_piconero;
    if (q.asked !== false || q.opens_in_blocks !== 0 || q.fee_from_amount !== true ||
        !exactDeposit(order, asset) || order.deposit_quote.decimals !== 12 || amount !== order.deposit_quote.atomic ||
        q.piconero !== Number(amount) || !receiptId(q.to) || q.to !== order.xmr_way_back.refund_to ||
        order.xmr_way_back.reclaim_atomic != null) throw invalid;
    if (!Number.isSafeInteger(fee) || fee <= 0 || BigInt(fee) >= BigInt(amount)) {
      throw new Error('A positive return after both network fees could not be estimated. Nothing was submitted.');
    }
    const net = BigInt(amount) - BigInt(fee);
    const coin = n => atomicDecimal(n,12) + ' ' + asset;
    const usd = n => price ? Number(n) / 1e12 * price : null;
    return {
      title,
      lines: [
        {label:'Quoted deposit', usd:usd(amount), estimate:true, detail:coin(amount) + ' before fees'},
        {label:name + ' network fees', usd:usd(fee), cost:true,
          detail:'Estimated ' + coin(fee) + ' for the payout and transfer to your holding.'},
        {label:'You get back', usd:usd(net), estimate:true,
          detail:'About ' + coin(net) + ' to ' + q.to + ' if you sent the quoted amount. The refund uses everything that reached the deposit address, less actual fees.'}
      ],
      warning:WARN_IRREVERSIBLE + ' ' + swap + 'If the mint lands first, you receive USDm instead.',
      matches:r => same(r) && r.reclaiming === true && r.amount_atomic === amount && r.piconero === q.piconero && r.to === q.to,
      pending:'Reclaim requested for ' + coin(amount) + ' before fees. Refund unverified.'
    };
  }
  const {sats, keep_sats:keep, fee_sats:fee, confirmations, refund_blocks:week, opens_in_blocks:left} = q;
  if (order.depositor_index == null || ![sats,keep,fee,confirmations,week].every(Number.isSafeInteger) ||
      sats <= 0 || fee <= 0 || keep < 0 || keep !== Math.max(0, sats - fee) || confirmations < 0 ||
      week <= 0 || left !== Math.max(0, week - confirmations) || typeof q.dust !== 'boolean') throw invalid;
  if (left) throw new Error('The refund opens in ' + left.toLocaleString() + ' more Bitcoin blocks (about ' + (left / 144).toFixed(1) + ' days).');
  if (q.dust || !keep) throw new Error('This deposit is too small to cover the refund fee and minimum output.');
  const coin = n => atomicDecimal(n,8) + ' ' + asset;
  const usd = n => price ? n / 1e8 * price : null;
  return {
    title,
    lines:[
      {label:'You get back', usd:usd(keep), estimate:true, detail:coin(keep) + ' to a fresh vault address'},
      {label:name + ' network fee', usd:usd(fee), cost:true, detail:coin(fee)}
    ],
    warning:WARN_IRREVERSIBLE + ' ' + swap + 'A successful refund closes this deposit without minting USDm.',
    matches:r => same(r) && r.reclaimed === true && r.sats === keep && r.fee_sats === fee && receiptId(r.to) &&
      typeof r.txid === 'string' && /^(?!0{64}$)[a-f0-9]{64}$/i.test(r.txid),
    pending:'Refund submitted for ' + coin(keep) + ' to your vault. Refund unverified.'
  };
}

async function doReclaimDeposit(order) {
  const swapId = order.swap_id;
  const selected = swapSelection(swapId);
  const button = document.getElementById('btnReclaimDeposit'), msg = document.getElementById('reclaimMsg');
  const current = () => selected() && button?.isConnected && msg?.isConnected;
  if (!current() || button.disabled || !receiptId(swapId)) return;
  button.disabled = true;
  msg.textContent = 'Checking refund terms…';
  let submitted = false;
  const uncertain = 'Refund status uncertain. Check this order in History before trying again.';
  try {
    const q = await walletCore('wallet_reclaim_deposit_quote', {swap_id:swapId});
    if (!current()) return;
    const price = await assetUsdPrice(order.asset);
    if (!current()) return;
    const review = reclaimReview(order, q, price);
    msg.textContent = '';
    const {title, lines, warning} = review;
    if (!(await confirmCost({title, lines, warning, confirmLabel:'Reclaim'})) || !current()) return;
    submitted = true;
    msg.textContent = 'Submitting the reclaim…';
    const result = await walletCore('wallet_reclaim_deposit', {swap_id:swapId});
    if (!current()) return;
    msg.textContent = review.matches(result) ? review.pending : uncertain;
    renderSwapHistory();
  } catch (e) {
    if (current()) msg.textContent = submitted ? uncertain : String(e?.message || e);
  } finally {
    if (!submitted && button.isConnected) button.disabled = false;
  }
}

// SWAP HISTORY — every swap this wallet made, newest first, locateable by swap_id; click one to re-track it live.
// ⭐ REDEEM — burn this minted deposit's USDm and pay its coin back to the address typed on the card (`wallet_redeem_swap`: the
// burn-verified peg-out a Sell runs, for exactly the USDm this deposit minted). Dollars first: the USDm burned at $1, the coin returned
// at the chain's mark where it has one; the address is named in the confirmation, since a payment to a wrong address is final.
async function doRedeemSwap(q) {
  const msg = document.getElementById('redeemMsg');
  const say = (h) => { if (msg) msg.innerHTML = sanitizeHtml(h); };
  const err = (e) => say('<div class="settings-empty" style="color:var(--red,#e2686b)">' + escapeHtml(String(e && (e.message || e)).replace(/^Error:\s*/, '')) + '</div>');
  const field = document.getElementById('redeemTo'), btn = document.getElementById('btnRedeemSwap');
  const to = field?.value.trim();
  if (!btn || btn.disabled || !verifiedSwapCredit(q) || q.redeem || q.then_pay) return;
  if (!to) { err('Enter the address that receives your coin.'); return; }
  const fast = !state.autoOpsec;
  const selected = swapSelection(q.swap_id);
  const current = () => selected() && btn.isConnected && field.isConnected &&
    field.value.trim() === to && fast === !state.autoOpsec;
  if (!current()) return;
  btn.disabled = true;
  let submitted = false;
  try {
    const asset = q.asset;
    const { q: plan, px, total, per } = await cashOutQuote({ amount:q.usdm_out, asset, payout:to,
      fast, outside:true, swapId:q.swap_id, session:_activitySession });
    if (!current()) return;
    const burn = plan.pieces.reduce((n, p) => n + p.burn_atomic, 0);
    const fee = Math.round(plan.network_fee_usdm * 1e8);
    const left = Math.round(plan.remainder_usdm * 1e8);
    if (String(burn + fee + left) !== q.credit_atomic) throw new Error('The quote no longer matches the verified credit.');
    const coin = atomicDecimal(total, String(per).length - 1);
    const feeKnown = asset === 'BTC' && plan.bitcoin_fee_known === true;
    const miner = feeKnown ? 'Up to ' + plan.bitcoin_fee_sats + ' sats at the current rate, deducted from the payout.'
      : 'Deducted from the payout. The final network fee is unknown.';
    if (!(await confirmCost({ title: 'Redeem to ' + asset + '?', confirmLabel: 'Redeem',
      lines: [
        { label:'Swap credit', usdAtomic:q.credit_atomic, exact:true, detail:potDecimal(q.credit_atomic) + ' USDm' },
        { label:'You burn', usdAtomic:burn, exact:true, detail:potDecimal(burn) + ' USDm' },
        { label:'Network fee', usdAtomic:fee, exact:true },
        { label:'Stays USDm', usdAtomic:left, exact:true, detail:potDecimal(left) + ' USDm' },
        { label:'Wallet fee (0.10%)', usdAtomic:plan.app_fee_atomic, exact:true },
        { label:'Estimated payout', usd:total / per * px, detail:coin + ' ' + asset + (feeKnown ? '' : ' before the network fee') + ' to ' + to },
        { label:asset + ' network fee', usd:feeKnown ? plan.bitcoin_fee_sats / per * px : null, cost:true, detail:miner }
      ], warning: WARN_IRREVERSIBLE + ' Check the full destination. The payout estimate can change.' }))) return;
    if (!current()) return;
    btn.textContent = 'Recording your redeem…';
    // ⭐ A-F246 (lane eco, 2026-12-07): the command records the redeem and answers at once; the card then follows its parts live
    // (wallet_swap_status carries the plan) and reads "✓ Redeemed" only once the chain burned every part. It said "USDm burned;
    // your BTC is on its way" when the command returned, while the USDm was at most set aside (MEASURED lap12_e, 242 s, no
    // progress shown in the meantime).
    const reply = await walletCore('wallet_redeem_swap', {
      swap_id: q.swap_id, redeem_to: to, review_id: plan.review_id
    });
    if (!current()) return;
    submitted = true;
    const recorded = reply?.ok === true && reply.redeeming === true && reply.redeem_to === to &&
      reply.review_id === plan.review_id && reply.redeem_swap_id === q.swap_id &&
      reply.usdm_set_aside === q.usdm_out && reply.plan?.asset === asset && reply.plan.usdm_requested === q.usdm_out;
    say(recorded ? '<div class="card-note">Redeeming — follow the parts below as the chain records them.</div>' :
      '<div class="card-note">Redemption unverified. Checking the order. Do not submit again.</div>');
    _lastSwapSig = '';
    startSwapPoll(q.swap_id);
    renderSwapHistory();
  } catch (e) {
    if (current()) err(e);
  } finally {
    if (!submitted && btn.isConnected) { btn.disabled = false; btn.textContent = 'Redeem to ' + q.asset; }
  }
}

async function renderSwapHistory() {
  const el = document.getElementById('swapHistory');
  if (!el) return;
  const session = _activitySession, read = ++_historyRead, net = state.net;
  const sameWallet = () => session === _activitySession && net === state.net;
  try {
    const r = await walletCore('wallet_swap_history');
    if (!sameWallet() || read !== _historyRead) return;
    const swaps = (r && r.swaps) || [];
    if (!swaps.length) { el.innerHTML = ''; return; }
    // History is a saved order list. Opening an order requests its current receipt.
    const label = { awaiting_reserve: 'reserve forming', awaiting_deposit: 'awaiting deposit',
      deposit_detected: 'deposit seen', minting: 'minting', gathering_quorum: 'quorum signing',
      published: 'published', minted: 'mint recorded · open to verify', redeemed: 'burn recorded · payout unverified',
      reclaimed: 'reclaim recorded · refund unverified' };
    el.innerHTML = '<div class="panel-head"><span>Swap history</span></div>' +
      swaps.map((s) => {
        const units = paymentUnits(String(s.usdm_out));
        const amount = s.coin_atomic != null ? 'coin deposit' : units ? potDecimal(units) + ' USDm' : 'amount unavailable';
        return `<div class="swap-hist-row" data-swap="${escapeHtml(s.swap_id)}"><div class="swap-hist-left">` +
          `<span class="swap-hist-id">${escapeHtml(s.swap_id)}</span>` +
          `<span class="swap-hist-meta">${escapeHtml(s.asset)} → ${amount}</span></div>` +
          `<span class="swap-hist-status pending">${escapeHtml(label[s.status] || s.status)}</span></div>`;
      }).join('');
    el.querySelectorAll('.swap-hist-row').forEach((row) => {
      row.onclick = async () => {
        const id = row.dataset.swap;
        if (!id || !sameWallet() || !row.isConnected || state.view !== 'buy') return;
        stopSwapPoll();
        state.activeSwap = id;
        const current = swapSelection(id);
        const rows = document.getElementById('buyRows');
        rows.textContent = 'Checking the selected swap…';
        try {
          const rec = await selectedSwap(id);
          if (current()) renderSwapCard(rec);
        } catch (_) {
          if (current()) rows.textContent = 'Waiting for this swap’s receipt. Do not deposit again.';
        }
        if (current()) startSwapPoll(id);
      };
    });
  } catch (_) {}
}

function reserveCoin(sym) {
  const row = satCoinRow(sym);
  return row?.usdm === true && Number.isInteger(row.decimals) && row.decimals >= 0 &&
    row.decimals <= 19 && ['vault','subaddress','external'].includes(row.usdm_destination) &&
    ['entry_mix','own_chain_shielded','public_one_time'].includes(row.deposit_opsec) ? row : null;
}
function reserveButtons() {
  const eligible = BRIDGE_COINS.filter(c => reserveCoin(c.sym) === c);
  for (const side of ['buy','sell']) {
    const seg = document.getElementById(side+'AssetSeg');
    seg.replaceChildren();
    for (const row of eligible) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.dataset.asset = row.sym;
      btn.className = 'seg-btn';
      btn.title = row.name || row.sym;
      const logo = COIN_LOGO[row.sym];
      if (typeof logo === 'string') {
        const img = document.createElement('img');
        img.alt = '';
        img.className = 'seg-coin';
        img.src = logo;
        btn.append(img);
      }
      btn.append(row.sym);
      seg.append(btn);
    }
    if (!eligible.length) seg.textContent = 'USDm reserves unavailable';
    const key = side+'Asset';
    if (!reserveCoin(state[key])) state[key] = eligible[0]?.sym || '';
  }
  document.getElementById('btnBuyQuote').disabled = !eligible.length;
}

function depositPieces() {
  const box = document.getElementById('depositPieces');
  const row = reserveCoin(state.buyAsset);
  const visible = row?.deposit_opsec === 'public_one_time' && state.autoOpsec;
  box.classList.toggle('hidden', !visible);
  box.replaceChildren();
  if (!visible) return;
  box.append('Choose a standard ' + row.sym + ' amount for a one-time deposit address. The transfer is public on its own network.');
  for (const units of row.deposit_pieces || []) {
    const b = document.createElement('button');
    b.className = 'chip';
    b.type = 'button';
    b.textContent = atomicDecimal(units,row.decimals);
    b.onclick = () => {
      state.buyInputMode = 'ASSET';
      document.getElementById('buyAmount').value = b.textContent;
      applyBuyInputMode();
      buyRecompute();
    };
    box.append(' ',b);
  }
}

async function loadBuy() {
  const revision = _paymentRevision;
  if (!BRIDGE_COINS.length) await loadBridgeCoins().catch(() => {});
  if (revision !== _paymentRevision || state.view !== 'buy') return;
  reserveButtons();
  state.buyInputMode = state.buyInputMode || 'USD'; // 'USD' = enter dollars (default, live-converted), 'ASSET' = enter BTC/XMR
  stopSwapPoll();
  const rows = document.getElementById('buyRows');
  if (rows) rows.innerHTML = '<div class="settings-empty">Enter an amount — you\'ll get a tracked swap with a reserve address to send your ' + escapeHtml(state.buyAsset) + ' to.</div>';
  applyBuyInputMode();
  // ⭐ COIN SWAP: "You get" USDm (a plain buy) or the OTHER coin (Bitcoin ↔ Monero in one action: the deposit mints USDm, which
  // the wallet then cashes out to the other coin on its own). The coin button always names the coin you are not paying with.
  state.buyGet = state.buyGet || 'USDM';
  const syncBuyGet = () => {
    const other = coinSwapTarget(state.buyAsset);
    if (!other) state.buyGet = 'USDM';
    const coinBtn = document.getElementById('buyGetCoin');
    coinBtn.classList.toggle('hidden', !other);
    coinBtn.textContent = other?.name || other?.sym || '';
    depositPieces();
    document.querySelectorAll('#buyGetSeg .seg-btn').forEach((x) => x.classList.toggle('active', x.dataset.get === state.buyGet));
    const addr = document.getElementById('buyPayoutAddr');
    if (addr) {
      addr.classList.toggle('hidden', state.buyGet !== 'COIN');
      addr.placeholder = other?.usdm_destination === 'subaddress' ? 'Your Monero address to receive the swap' : 'A Bitcoin address to receive the swap — leave empty to receive in this wallet\'s own vault';
    }
    const go = document.getElementById('btnBuyQuote');
    if (go) go.textContent = state.buyGet === 'COIN' ? 'Swap to ' + coinBtn.textContent : 'Generate swap address';
  };
  document.querySelectorAll('#buyGetSeg .seg-btn').forEach((b) => { b.onclick = () => { state.buyGet = b.dataset.get; syncBuyGet(); }; });
  state.syncBuyGet = syncBuyGet;
  syncBuyGet();
  document.querySelectorAll('#buyAssetSeg .seg-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.asset === state.buyAsset);
    b.onclick = () => {
      if (state.buyAsset !== b.dataset.asset) {
        stopSwapPoll();
        state.activeSwap = null;
        _lastSwapSig = null;
        rows.replaceChildren();
        document.getElementById('buyPayoutAddr').value = '';
        document.getElementById('addMoneyCosts').replaceChildren();
        document.getElementById('buyBackingBadge').textContent = 'set by governance';
      }
      state.buyAsset = b.dataset.asset;
      document.querySelectorAll('#buyAssetSeg .seg-btn').forEach((x) => x.classList.toggle('active', x === b));
      applyBuyInputMode();
      buyRecompute();
      if (state.syncBuyGet) state.syncBuyGet(); // the swap's "You get" coin is always the one you are not paying with
    };
  });
  const tog = document.getElementById('buyUnitToggle');
  if (tog) tog.onclick = () => {
    state.buyInputMode = (state.buyInputMode || 'USD') === 'USD' ? 'ASSET' : 'USD';
    applyBuyInputMode();
    buyRecompute();
  };
  const inp = document.getElementById('buyAmount');
  if (inp && !inp._buyWired) { inp._buyWired = true; inp.addEventListener('input', buyRecompute); }
  buyRecompute();
  // Buy/Sell mode toggle: Buy = mint (deposit → USDm), Sell = burn (USDm → deposit released). Same card, both ways.
  state.buyMode = state.buyMode || 'buy';
  document.querySelectorAll('#buyModeSeg .seg-btn').forEach((b) => { b.onclick = () => applyBuyMode(b.dataset.mode); });
  wireSellForm();
  applyBuyMode(state.buyMode);
  renderSwapHistory();
}

// Show the Buy form (mint) or the Sell form (burn) + reflect it in the segmented toggle, the view title, and the
// active poll (Sell has no live deposit poll). A first-class direction toggle — NOT a buried redeem button.
function applyBuyMode(mode) {
  // E1: providing liquidity lives on the Earn page; the Buy page's Earn tab takes the person there
  if (mode === 'earn') { switchView('earn'); setTimeout(() => { const c = document.getElementById('lpCard'); if (c) c.scrollIntoView({ block: 'start', behavior: 'smooth' }); }, 60); return; }
  state.buyMode = mode === 'sell' || mode === 'sat' || mode === 'earn' ? mode : 'buy';
  const sell = state.buyMode === 'sell';
  const sat = state.buyMode === 'sat';
  const earn = state.buyMode === 'earn';
  const bf = document.getElementById('buyForm'); if (bf) bf.classList.toggle('hidden', sell || sat || earn);
  const sf = document.getElementById('sellForm'); if (sf) sf.classList.toggle('hidden', !sell);
  const tf = document.getElementById('satForm'); if (tf) tf.classList.toggle('hidden', !sat);
  const ef = document.getElementById('earnForm'); if (ef) ef.classList.toggle('hidden', !earn);
  document.querySelectorAll('#buyModeSeg .seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.mode === state.buyMode));
  const t = document.getElementById('buySellTitle'); if (t) t.textContent = earn ? 'Earn' : sat ? 'Trade SAT' : sell ? 'Cash out' : 'Buy USDm';
  const s = document.getElementById('buySellSub'); if (s) s.textContent = earn ? 'Deposit SAT into a pool · earn every trade\'s fee · withdraw any time' : sat ? 'Trade SAT with supported coins' : sell ? 'Choose a coin and review where each piece will go' : 'Deposit a supported coin to receive USDm';
  if (sell) { stopSwapPoll(); sellRecompute(); renderCashOutPlans(); startCashOutPoll(); } else { stopCashOutPoll(); }
  if (sat) { wireSatForm(); startSatPoll(); startSatChart(); } else { stopSatPoll(); stopSatChart(); }
  if (earn) { wireEarnForm(); startEarnPoll(); } else { stopEarnPoll(); }
}

// ⭐ XMR-CASH-OUT: the default destination is this wallet's OWN coin, a fresh address a piece — the Bitcoin vault's for Bitcoin, a
// fresh subaddress of the person's own Monero wallet for Monero (the core opens one a piece when the cash-out is recorded).
function sellOwnWords(asset) {
  const destination = reserveCoin(asset)?.usdm_destination;
  if (destination !== 'vault' && destination !== 'subaddress') return {addr:'Enter a receiving address on the ' + asset + ' network'};
  return destination === 'subaddress'
    ? { button: 'My Monero wallet (fresh addresses)', title: 'A fresh subaddress of this wallet\'s own Monero for every piece — never reused', to: 'fresh addresses of your own Monero wallet', addr: 'Your Monero address to receive the payout (reusing an address links your pieces)' }
    : { button: 'My vault (fresh addresses)', title: 'A fresh address of this wallet\'s own Bitcoin vault for every piece — never reused', to: 'fresh vault addresses', addr: 'Your BTC address to receive the payout (reusing an address links your pieces)' };
}
function sellDestWords() {
  const w = sellOwnWords(state.sellAsset);
  const row = reserveCoin(state.sellAsset);
  const ready = row?.usdm_cashout === true;
  if (!w.button) state.sellDest = 'outside';
  else state.sellDest ||= 'vault';
  const own = document.querySelector('#sellDestSeg [data-dest="vault"]');
  own.classList.toggle('hidden', !w.button);
  own.disabled = !w.button;
  own.textContent = w.button || '';
  own.title = w.title || '';
  document.querySelectorAll('#sellDestSeg .seg-btn').forEach(b=>b.classList.toggle('active',b.dataset.dest===state.sellDest));
  const ta = document.getElementById('sellPayoutAddr');
  ta.placeholder = w.addr;
  ta.classList.toggle('hidden',state.sellDest !== 'outside');
  ta.disabled = !ready;
  ta.oninput = sellRecompute;
  document.getElementById('btnSellUsdm').disabled = !ready;
}

// Wire the Sell form: asset toggle, live receive-calc, and the Sell button → wallet_sell_usdm (confidential burn + peg-out).
function wireSellForm() {
  document.querySelectorAll('#sellAssetSeg .seg-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.asset === state.sellAsset);
    b.onclick = () => {
      if (state.sellAsset !== b.dataset.asset) {
        document.getElementById('sellPayoutAddr').value = '';
        document.getElementById('sellRows').replaceChildren();
        state.sellDest = 'vault';
      }
      state.sellAsset = b.dataset.asset;
      document.querySelectorAll('#sellAssetSeg .seg-btn').forEach((x) => x.classList.toggle('active', x === b));
      sellDestWords();
      state.sellPrice = null; sellRecompute();
    };
  });
  sellDestWords();
  const inp = document.getElementById('sellAmount');
  if (inp && !inp._sellWired) { inp._sellWired = true; inp.addEventListener('input', sellRecompute); }
  const btn = document.getElementById('btnSellUsdm');
  if (btn && !btn._sellWired) { btn._sellWired = true; btn.addEventListener('click', doCashOut); }
  // §BR-6: the destination — the wallet's own vault (a fresh address per piece, the default) or an outside address
  state.sellDest = state.sellDest || 'vault';
  document.querySelectorAll('#sellDestSeg .seg-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.dest === state.sellDest);
    b.onclick = () => {
      state.sellDest = b.dataset.dest;
      sellDestWords();
      sellRecompute();
    };
  });
  wireAutoOpsec();
}

// ⭐ §BR-11 "BOND MY REWARDS" — OFF by default (bonding is the holder's choice). Turning it ON passes one confirmation that
// names the cost ($0.00) and the 21-day unbonding; every later mining reward then goes straight into the custody bond.
// Re-read a setting after saving. A rejected or malformed read is
// unknown. An old dialog cannot apply to another wallet session.
function wireWalletChoice(id, read, save, review, hint) {
  const button = document.getElementById(id + 'Toggle');
  if (!button) return;
  const session = state.holdings;
  const status = document.getElementById(id + 'State');
  const detail = document.getElementById(id + 'Hint');
  if (button.choiceSession === session && button.disabled) return;
  button.choiceSession = session;
  const current = () => holdingCurrent(session) && button.choiceSession === session;
  const checked = async () => {
    const value = await read().catch(() => null);
    return walletReplyOk(value) && typeof value.on === 'boolean' ? value : null;
  };
  const paint = (r, warning) => {
    if (!current()) return;
    status.textContent = r ? (r.on ? 'on' : 'off') : 'Unavailable';
    button.textContent = r ? (r.on ? 'Turn off' : 'Turn on') : 'Retry';
    detail.textContent = warning || (r ? hint(r) : 'Cannot read this wallet’s setting. Retry to check it.');
    button.disabled = false;
    button.onclick = async () => {
      if (!current() || button.disabled) return;
      button.disabled = true;
      const prior = await checked();
      if (!current()) return;
      if (!r || !prior || prior.on !== r.on) return paint(prior);
      const on = !prior.on;
      if (on) {
        const terms = review(prior);
        if (!terms) return paint(prior, 'Cannot verify the fee. The setting is unchanged.');
        if (!await confirmCost(terms)) return paint(prior);
      } else {
        const name = button.closest('.settings-row')?.querySelector('.settings-k')?.textContent || 'this setting';
        if (!await confirmCost({title:'Turn off ' + name + '?', confirmLabel:'Turn off',
          lines:[{label:'Fee to turn off', usd:0}],
          warning:'This changes future choices. Existing transactions are unaffected.'})) return paint(prior);
      }
      if (!current()) return;
      const answer = await save(on).catch(() => null);
      if (!current()) return;
      const stored = await checked();
      const warning = !stored ? 'Cannot verify this change. Retry to read the current setting.' :
        stored.on !== on ? 'The change was not saved. The current setting is shown.' :
        !walletReplyOk(answer) || answer.on !== on ? 'The save response was unclear. The current setting was read back.' : '';
      paint(stored, warning);
    };
  };
  button.disabled = true;
  status.textContent = 'Checking…';
  button.textContent = 'Checking…';
  detail.textContent = '';
  checked().then(r => paint(r));
}

function wireBondRewards() {
  wireWalletChoice('bondRewards', () => walletCore('wallet_bond_rewards'),
    on => walletCore('wallet_set_bond_rewards', {on}),
    () => ({ title: 'Bond my rewards?', confirmLabel: 'Bond my rewards',
      lines: [{label:'Network fee', usd:0, detail:'no USDm is spent'}],
      warning: 'Each SAT your node mines goes straight into your validator custody bond and earns the bonders’ share (25%) of every network fee, paid weekly. The default unbonding window is 21 days.' }),
    r => r.on ? 'Mining rewards go to your custody bond. The default unbonding window is 21 days.' :
      'Mining rewards go to your spendable balance. If bonded, the default unbonding window is 21 days.');
}

function wireRewardsBtc() {
  wireWalletChoice('rewardsBtc', () => walletCore('wallet_rewards_in_btc'),
    on => walletCore('wallet_set_rewards_in_btc', {on}),
    r => validPaymentAmount(r.fee_atomic) ? {
      title:'Take my rewards in Bitcoin?', confirmLabel:'Take rewards in Bitcoin',
      lines:[{label:'Network fees per payout piece', usdAtomic:r.fee_atomic,
        detail:'Includes staging and claiming. Bitcoin miner fees also apply.'}],
      warning:'Final, spendable rewards can be converted to Bitcoin once they cover a payout piece and both fees. Smaller amounts stay in USDm. Payouts to your vault include a privacy delay.'
    } : null,
    r => {
      const tally = r.tally_atomic === '0' || validPaymentAmount(r.tally_atomic)
        ? potDecimal(r.tally_atomic) + ' USDm in final, spendable rewards available for conversion.' : 'Checking reward finality…';
      const prior = validPaymentAmount(r.legacy_unverified_atomic)
        ? ' The older tally of ' + potDecimal(r.legacy_unverified_atomic) + ' USDm lacks individual receipts and is excluded from automatic payouts.' : '';
      return (r.on ? tally : 'Rewards stay in USDm while this setting is off.') + prior;
    });
}

function wireRemix() {
  wireWalletChoice('remix', () => walletCore('wallet_remix'),
    on => walletCore('wallet_set_remix', {on}),
    () => ({ title:'Remix to widen private rounds?', confirmLabel:'Start remixing',
      lines:[{label:'Example Bitcoin network fee per round', usd:0.3,
        detail:'Illustration only. Actual miner fees vary and can be higher. Each round draws from your vault.'}],
      warning:'Bitcoin in your vault keeps joining private deposit rounds, becomes USDm, then cashes back out to your vault after the privacy delay. Every round costs a Bitcoin network fee.' }),
    r => r.on ? 'Remixing is on. Bitcoin miner fees apply to each round.' : 'Automatic remixing is off.');
}

// ⭐ §BR-3 17.3 — DELEGATE SAT: one tap delegates to a validator (any seated one by default), one tap undelegates all; a
// matured undelegation returns to the balance by itself. Every value-moving tap passes one confirmation naming the cost
// ($0.00), the 21-day unbonding and the slashing risk.
function refreshDelegations(background = false) {
  return readGovernanceCard('wallet_delegations', background, renderDelegations);
}
// A stored position has its own maturity. Only the tip and tick length
// come from the current snapshot. A zero delay still requires release.
function delegationWaitMs(schedule, maturity) {
  const {tip_tick:tip, tick_ms:ms} = schedule || {};
  if (!Number.isSafeInteger(tip) || tip < 0 || !Number.isSafeInteger(ms) || ms <= 0 ||
      !Number.isSafeInteger(maturity) || maturity <= 0) return null;
  const wait = Math.max(0, maturity - tip) * ms;
  return Number.isSafeInteger(wait) ? wait : null;
}
function renderDelegations(r) {
  if (!confirmedWalletRead(r)) r = null;
  const list = document.getElementById('delegateList');
  const avail = document.getElementById('delegateAvail');
  if (avail) avail.textContent = 'Validators: ' + (r && r.validators_to_delegate_to != null ? r.validators_to_delegate_to : '—');
  const vl = document.getElementById('delegateValidators');
  if (vl) {
    const vs = Array.isArray(r?.validators) ? r.validators.filter(v =>
      /^[0-9a-f]{64}$/i.test(v?.validator) && bondUnits(v.sat_atomic) && v.sat_atomic !== '0') : [];
    window.renderValidatorWeights?.(vs.length === r?.validators_to_delegate_to && vs.length === r?.validators?.length ? vs : null);
    vl.innerHTML = vs.length ? vs.map((v) => '<div class="validator-row" data-vid="' + escapeHtml(v.validator) + '">' + escapeHtml(String(v.validator).slice(0, 12)) + '… · ' +
      escapeHtml(bondAmount(v.sat_atomic)) + ' bonded · tap to choose</div>').join('') : '';
    vl.querySelectorAll('.validator-row').forEach((el) => el.addEventListener('click', () => {
      const f = document.getElementById('delegateValidator'); if (f) f.value = el.getAttribute('data-vid');
    }));
  }
  if (!list) return;
  const rows = r?.delegations;
  const waits = Array.isArray(rows) && rows.map(d => delegationWaitMs(r.schedule,d?.matures_at_tick));
  if (!waits || rows.some((d,i) => !bondUnits(d?.sat_atomic) || d.sat_atomic === '0' ||
      !['delegated','unbonding','releasing'].includes(d.state) ||
      (d.state === 'delegated' ? !/^[0-9a-f]{64}$/i.test(d.validator) :
        waits[i] === null || (d.state === 'releasing') !== (waits[i] === 0)))) {
    list.textContent = 'Delegation status unavailable.';
    return;
  }
  if (!rows.length) { list.textContent = 'You have no delegated SAT.'; return; }
  list.innerHTML = rows.map((d,i) => {
    const sat = potDecimal(d.sat_atomic);
    const row = '<div data-state="' + d.state + '" data-atomic="' + d.sat_atomic + '"';
    if (d.state === 'delegated') return row + ' data-validator="' + escapeHtml(d.validator) + '">' +
      escapeHtml(sat) + ' SAT delegated to ' + escapeHtml(d.validator.slice(0, 12)) + '…' +
      (bondUnits(d.earned_atomic) ? ' · earned ' + usdAtomicText(d.earned_atomic) + ' USDm' : ' · earnings unavailable') + '</div>';
    const pending = row + ' data-maturity="' + d.matures_at_tick + '">' + escapeHtml(sat) + ' SAT';
    if (d.state === 'releasing') return pending + ' · release pending since chain tick ' + d.matures_at_tick +
      '. Check your spendable balance for the return.</div>';
    return pending + ' unbonding · ' + chainDurationText(waits[i]) +
      ' of chain time remaining · matures at chain tick ' + d.matures_at_tick + '</div>';
  }).join('');
}
function delegationReceipt(row) {
  return confirmedWalletRead(row) && row.verdict === 'PUBLISHED' && row.fee_atomic === '0' &&
    typeof row.validator === 'string' && /^[0-9a-f]{64}$/i.test(row.validator) &&
    typeof row.sat_atomic === 'string' && /^[1-9]\d{0,19}$/.test(row.sat_atomic) && BigInt(row.sat_atomic) <= 0xffffffffffffffffn;
}
async function doDelegate() {
  const st = document.getElementById('delegateStatus'), btn = document.getElementById('btnDelegate');
  const input = document.getElementById('delegateAmount'), field = document.getElementById('delegateValidator');
  if (btn.disabled) return;
  const text = input.value, units = validatorSatUnits(text), vid = field.value.trim().toLowerCase();
  const session = state.holdings;
  const error = msg => { st.className = 'send-status err'; st.textContent = msg; };
  if (!units) return error('Enter a SAT amount in whole base units.');
  if (vid && !/^[0-9a-f]{64}$/.test(vid)) return error('Enter a complete validator ID or leave it empty for any seated validator.');
  const shown = bondAmount(units);
  const review = beginValidatorReview(['btnDelegate','btnUndelegate']);
  if (!review) return;
  const current = () => review.current() && session === state.holdings;
  const changed = () => input.value !== text || field.value.trim().toLowerCase() !== vid;
  try {
    st.className = 'send-status'; st.textContent = 'Checking spendable SAT…';
    const funds = await refreshBondAvail();
    if (!current()) return;
    st.textContent = '';
    if (!funds?.largest) return error('Cannot verify the SAT available for delegation. Nothing was submitted.');
    if (changed()) return error('The delegation changed. Review it again.');
    if (units > BigInt(funds.largest)) return error('One note must cover the delegation. You can delegate up to ' + bondAmount(funds.largest) + '.');
    const remaining = bondAmount(BigInt(funds.total) - units);
    if (!(await confirmCost({ title: 'Delegate ' + shown + '?', confirmLabel: 'Delegate',
      lines: [{ label:'Your SAT', usd:null, detail:'Spendable now: ' + bondAmount(funds.total) +
        ' · Largest note: ' + bondAmount(funds.largest) + ' · After settlement: ' + remaining },
        { label: 'Validator', usd: null, detail: vid || 'Any seated validator, selected by the wallet' },
        { label: 'Network fee', usd: 0, detail: 'no USDm is spent' }],
      warning: 'Your SAT joins the validator’s custody weight. Rewards depend on its uptime. The default unbonding window is 21 days. Epoch rounding and release add time. If the validator is slashed for double-signing or a bad key, only its own bond is burned and your SAT comes back. If it helps steal from the reserve, you lose the SAT delegated to it.' }))) return;
    if (!current()) return;
    if (changed() || funds.total !== governanceFunds?.total || funds.largest !== governanceFunds?.largest)
      return error('The delegation or spendable SAT changed. Review it again.');
    st.className = 'send-status'; st.textContent = 'Submitting delegation…';
    const r = await walletCore('wallet_delegate_sat', { amountSat: atomicDecimal(units, 8), vidHex: vid });
    if (!current()) return;
    if (!delegationReceipt(r) || r.sat_atomic !== String(units) || (vid && vid !== r.validator.toLowerCase())) {
      return error('Delegation unconfirmed. Check the delegation list before trying again.');
    }
    st.textContent = 'Delegation submitted for ' + shown + ' to ' + r.validator + ' · confirmation pending.';
    refreshDelegations();
  } catch (e) {
    if (current())
      error('Delegation unconfirmed. ' + String(e?.message || e));
  }
  finally { review.finish(); }
}
async function doUndelegate() {
  const st = document.getElementById('delegateStatus');
  const review = beginValidatorReview(['btnDelegate','btnUndelegate']);
  if (!review) return;
  const {current} = review;
  const pair = row => {
    if (typeof row?.validator !== 'string' || !/^[0-9a-f]{64}$/.test(row.validator) ||
        !bondUnits(row.sat_atomic) || row.sat_atomic === '0') throw Error('Cannot verify a delegated amount.');
    return [row.validator, row.sat_atomic];
  };
  st.className = 'send-status';
  st.textContent = 'Checking your delegations…';
  try {
    const preview = await walletCore('wallet_delegations');
    const list = preview?.delegations, schedule = preview?.schedule;
    if (!current()) return;
    if (!confirmedWalletRead(preview) || !Array.isArray(list) || list.some(row => !['delegated','unbonding','releasing'].includes(row?.state))) {
      throw Error('Cannot verify your delegation list.');
    }
    const reviewed = list.filter(row => row.state === 'delegated').map(pair).sort();
    if (!reviewed.length) throw Error('No active delegations to return.');
    const {tip_tick:tip, window_ticks:windowTicks, matures_at_tick:maturity} = schedule || {};
    const wait = delegationWaitMs(schedule, maturity);
    if (wait === null || !Number.isSafeInteger(windowTicks) || windowTicks <= 0 || maturity - tip < windowTicks) {
      throw Error('Cannot verify the undelegation schedule.');
    }
    const delay = chainDurationText(wait);
    const total = reviewed.reduce((sum, [,units]) => sum + BigInt(units), 0n);
    if (!bondUnits(String(total))) throw Error('The delegated SAT total is out of range.');
    const lines = reviewed.map(([validator,units]) => ({label:bondAmount(units),usd:null,detail:validator}));
    lines.push({label:'Network fee',usd:0,detail:'no USDm is spent'});
    st.textContent = '';
    if (!(await confirmCost({ title: 'Undelegate ' + bondAmount(total) + '?', confirmLabel: 'Undelegate', lines,
      warning: 'Current chain tick ' + tip + '. Scheduled maturity at tick ' + maturity + ' in ' + delay +
        ' of chain time. The window can differ from the 21-day default. Earnings stop at settlement. You can spend the SAT only after release.' }))) return;
    if (!current()) return;
    st.className = 'send-status'; st.textContent = 'Submitting undelegations…';
    const r = await walletCore('wallet_undelegate_sat', {reviewed,schedule}), rows = r?.undelegated;
    if (!current()) return;
    if (!confirmedWalletRead(r) || !Array.isArray(rows) || rows.length !== reviewed.length || rows.length !== r.requested ||
        !rows.every(row => delegationReceipt(row) && bondUnits(row.yield_atomic)) ||
        rows.map(pair).sort().some(([id,n], i) => id !== reviewed[i][0] || n !== reviewed[i][1]) ||
        !Number.isSafeInteger(r.tip_tick) || r.tip_tick < tip || r.matures_at_tick !== maturity || maturity - r.tip_tick < windowTicks) {
      throw new Error('Check your delegation list before trying again.');
    }
    // The submitted yield can differ from a preview taken at an earlier
    // tick. It is separate from the SAT principal, and still pending.
    const submitted = rows.reduce((sum,row) => sum + BigInt(row.yield_atomic), 0n);
    const totals = {verdict:'PUBLISHED',fee_atomic:'0',sat_atomic:String(total),yield_atomic:String(submitted)};
    if (!bondUnits(totals.yield_atomic) ||
        Object.entries(totals).some(([key,value]) => Object.hasOwn(r,key) && r[key] !== value)) {
      throw new Error('The receipt totals do not match. Check your delegation list before trying again.');
    }
    st.textContent = 'Undelegation submitted for ' + potDecimal(total) + ' SAT · confirmation pending. Submitted yield ' +
      potDecimal(submitted) + ' USDm · network fee $0.00. Scheduled maturity at chain tick ' + maturity +
      '. Check your spendable balance for the return.';
  } catch (e) {
    if (!current()) return;
    st.className = 'send-status err'; st.textContent = 'Undelegation unconfirmed. ' + String(e?.message || e);
  } finally { review.finish(); if (current()) refreshDelegations(); }
}
function wireDelegations() {
  const d = document.getElementById('btnDelegate');
  if (d && !d._wired) { d._wired = true; d.addEventListener('click', doDelegate); }
  const u = document.getElementById('btnUndelegate');
  if (u && !u._wired) { u._wired = true; u.addEventListener('click', doUndelegate); }
  refreshDelegations();
}

// ⭐ §BR-10 — UPDATES, THE BITCOIN MODEL: the wallet never installs anything on its own. A release is offered only when three
// independent builders attest the same hash on chain; an emergency release says so plainly; a network upgrade shows its live
// signalling status. "Check a downloaded release" verifies a file against the attested hash before the user installs it.
async function refreshUpdates() {
  let r = null;
  try { r = await walletCore('wallet_update_status'); } catch (_) { r = null; }
  const set = (id, txt) => { const el = document.getElementById(id); if (el) el.textContent = txt; };
  const btn = document.getElementById('btnVerifyRelease');
  if (!r) { set('updateState', 'could not check'); return; }
  const dl = document.getElementById('btnDownloadRelease');
  if (r.available) {
    set('updateState', (r.emergency ? 'Security update — only blocks an attack; changes nothing else · ' : 'Update available · ') + 'v' + r.version + ' (' + r.builders + ' builders agree)');
    set('updateNotes', r.notes || '');
    if (btn) btn.classList.remove('hidden');
    if (dl && !state.releasePath) dl.classList.remove('hidden');
  } else {
    set('updateState', 'Up to date (v' + r.current + ')');
    set('updateNotes', '');
    if (btn) btn.classList.add('hidden');
    if (dl) dl.classList.add('hidden');
  }
  const rules = (r.deployments || []).map((d) => d.name + ': ' + d.state).join(' · ');
  set('updateRules', (r.update_needed ? 'Update needed to keep validating new rules — your node keeps following the network safely meanwhile. ' : '')
    + (rules ? 'Network upgrades: ' + rules : ''));
}
async function doVerifyRelease() {
  const st = document.getElementById('updateStatus');
  const path = window.prompt('Path of the downloaded release file');
  if (!path) return;
  st.className = 'send-status'; st.textContent = 'Checking…';
  try {
    const r = await walletCore('wallet_verify_release', { path });
    st.className = r && r.matches ? 'send-status ok' : 'send-status err';
    st.textContent = r && r.matches ? 'This file is the release three builders attested — safe to install.' : 'This file is NOT the attested release. Do not install it.';
  } catch (e) { st.className = 'send-status err'; st.textContent = 'Could not check: ' + (e && (e.message || e)); }
}
// One tap downloads the attested release over Tor through this wallet's node (each part checked against the builders' hash
// as it lands); the wallet then re-checks the whole file and offers "Open installer" — it never installs anything by itself.
async function doDownloadRelease() {
  const st = document.getElementById('updateStatus');
  const dl = document.getElementById('btnDownloadRelease');
  if (dl) dl.disabled = true;
  st.className = 'send-status';
  for (let tries = 0; tries < 1800; tries++) {
    let r = null;
    try { r = await walletCore('wallet_download_release'); }
    catch (e) { st.className = 'send-status err'; st.textContent = 'Download stopped: ' + (e && (e.message || e)); if (dl) dl.disabled = false; return; }
    if (r && r.done) {
      state.releasePath = r.path;
      st.className = 'send-status ok';
      st.textContent = 'Downloaded and checked against the builders\' hash — saved to ' + r.path;
      if (dl) dl.classList.add('hidden');
      const op = document.getElementById('btnOpenRelease'); if (op) op.classList.remove('hidden');
      return;
    }
    st.textContent = r && r.chunks ? ('Downloading over Tor · ' + r.held + ' of ' + r.chunks + ' parts checked') : 'Asking peers for the release…';
    await new Promise((res) => setTimeout(res, 2000));
  }
  st.className = 'send-status err'; st.textContent = 'No peer has served the release yet — try again later.';
  if (dl) dl.disabled = false;
}
async function doOpenRelease() {
  const st = document.getElementById('updateStatus');
  if (!state.releasePath) return;
  if (!(await confirmCost({ title: 'Open the installer?', confirmLabel: 'Open installer', lines: [{ label: 'Cost', usd: 0, detail: 'free' }],
    warning: 'This opens the release three builders attested. Your wallet and funds stay as they are; your node resumes where it stopped after the update.' }))) return;
  try { await walletCore('wallet_open_release', { path: state.releasePath }); st.className = 'send-status ok'; st.textContent = 'The installer is open.'; }
  catch (e) { st.className = 'send-status err'; st.textContent = 'Not opened: ' + (e && (e.message || e)); }
}
// The update is offered on the Wallet page too, where the owner looks first: the same on-chain attestation the Updates
// card reads. A tap opens Settings at the Updates card and starts the download over Tor; nothing is installed by a tap
// here (opening the installer is its own confirmed step).
// ⭐ THE ONE-CLICK UPDATE (lane speed5, 2026-11-18; updater.rs): the signed release on GitHub, read over Tor. Shown first when it
// offers a newer version; one tap asks once, then the wallet downloads it, refuses it unless the release key's signature, its
// size and its hash all match, installs it and reopens. Nothing happens without that tap.
// ⛔ UPDATE-PROGRESS (user 2026-11-28: "the wallet still shows the install button that does nothing for a while instead of saying
// 'restarting' … could confuse users into thinking the update doesnt work"). From the tap on, the banner is a STATUS LINE with a
// spinner and no button: each phase the updater reports (checking, downloading N of M MB over Tor, checking the signature,
// installing, restarting) is shown as it happens, read every second (`update_progress`), and it never turns back into "Install"
// unless the install fails (then "Retry"). A wallet opened while the system is still replacing it reads "Finishing the update".
function updatePhaseText(p, version) {
  const mb = (n) => (Number(n || 0) / 1048576).toFixed(1);
  switch (p && p.phase) {
    case 'checking': return 'Checking the release for v' + version + '…';
    case 'downloading': return 'Downloading v' + version + ' over Tor · ' + mb(p.got) + ' of ' + mb(p.total) + ' MB';
    case 'verifying': return 'Checking that v' + version + ' is the signed release…';
    case 'installing': return 'Installing v' + version + '…';
    case 'restarting': return 'Restarting — the wallet closes and reopens on its own';
    default: return null;
  }
}
function setUpdateBusy(b, busy, text) {
  b._busy = busy;
  b.classList.toggle('ub-busy', busy);
  b.disabled = busy;
  if (text) document.getElementById('updateBannerText').textContent = text;
}
async function refreshSignedUpdate(b) {
  let u = null;
  try { u = await walletCore('update_check'); } catch (_) { u = null; }
  if (u && u.installing) {
    b.hidden = false;
    setUpdateBusy(b, true, 'Finishing the update to v' + u.installing + ' — the wallet reopens on its own');
    return true;
  }
  if (!(u && u.available)) return false;
  b.hidden = false;
  const mb = u.size ? ' · ' + Math.max(1, Math.round(u.size / 1048576)) + ' MB' : '';
  document.getElementById('updateBannerText').textContent = 'Update available · v' + u.version + mb;
  const go = b.querySelector('.ub-go'); if (go) go.textContent = 'Install ›';
  if (!b._signedWired) {
    b._signedWired = true;
    b._wired = true; // this banner now installs the signed release; the attested-release card stays in Settings
    b.addEventListener('click', async () => {
      if (b._busy) return;
      const ok = await confirmCost({
        title: 'Install version ' + u.version + '?', confirmLabel: 'Install',
        lines: [{ label: 'Cost', usd: 0, detail: 'free' }],
        warning: (u.notes ? u.notes + ' ' : '') + 'The wallet downloads it over Tor, checks it is the signed MonerousD release, installs it and reopens. Your funds, seed and node stay as they are.',
      });
      if (!ok) return;
      setUpdateBusy(b, true, 'Checking the release for v' + u.version + '…');
      const poll = setInterval(async () => {
        let p = null;
        try { p = await walletCore('update_progress'); } catch (_) { p = null; }
        const t = updatePhaseText(p, u.version);
        if (t && b._busy) document.getElementById('updateBannerText').textContent = t;
      }, 1000);
      try {
        const r = await walletCore('update_install');
        clearInterval(poll);
        // the install is handed to the system: the banner stays a status line until the wallet closes (it never offers Install again)
        setUpdateBusy(b, true, r && r.next === 'restart'
          ? 'Restarting — the wallet closes and reopens on its own in a few seconds'
          : ((r && r.message) || 'Installing…'));
      } catch (e) {
        clearInterval(poll);
        setUpdateBusy(b, false, 'Update stopped: ' + (e && (e.message || e)));
        if (go) go.textContent = 'Retry ›';
      }
    });
  }
  return true;
}

async function refreshUpdateBanner() {
  const b = document.getElementById('updateBanner');
  if (!b) return;
  if (b._busy || (await refreshSignedUpdate(b))) return;
  let r = null;
  try { r = await walletCore('wallet_update_status'); } catch (_) { r = null; }
  const on = !!(r && r.available);
  b.hidden = !on;
  if (!on) return;
  document.getElementById('updateBannerText').textContent = (r.emergency ? 'Security update' : 'Update available') + ' · v' + r.version + ' · ' + r.builders + ' builders agree';
  if (!b._wired) {
    b._wired = true;
    b.addEventListener('click', () => {
      switchView('settings');
      if (window.mobileLayout) window.mobileLayout.schedule();
      setTimeout(() => {
        const card = document.getElementById('updateCard');
        if (card) card.scrollIntoView({ behavior: 'smooth', block: 'start' });
        if (!state.releasePath) doDownloadRelease();
      }, 350);
    });
  }
}
document.addEventListener('DOMContentLoaded', () => {
  setTimeout(refreshUpdateBanner, 5000);
  setInterval(() => { if (document.visibilityState === 'visible') refreshUpdateBanner(); }, 30 * 60 * 1000);
  // a person who brings the wallet back to the front sees a release published since the last look (user 2026-11-19: "i have
  // the wallet open now and dont see the automatic new update banner upon the release" — the 30-minute tick had not come round).
  // At most one look every two minutes: the manifest (~1 KB) and its signature (3,309 B) over Tor, nothing about this wallet.
  let lastLook = Date.now();
  const lookAgain = () => { if (document.visibilityState === 'visible' && Date.now() - lastLook > 120000) { lastLook = Date.now(); refreshUpdateBanner(); } };
  document.addEventListener('visibilitychange', lookAgain);
  window.addEventListener('focus', lookAgain);
});
function wireUpdates() {
  const b = document.getElementById('btnVerifyRelease');
  if (b && !b._wired) { b._wired = true; b.addEventListener('click', doVerifyRelease); }
  const d = document.getElementById('btnDownloadRelease');
  if (d && !d._wired) { d._wired = true; d.addEventListener('click', doDownloadRelease); }
  const o = document.getElementById('btnOpenRelease');
  if (o && !o._wired) { o._wired = true; o.addEventListener('click', doOpenRelease); }
  refreshUpdates();
}

// ⭐ AUTO-OPSEC (user 2026-10-28): ON by default — every privacy step is automatic and the wallet refuses the ones that
// would break it. Turning it OFF (for funds now, or no need for privacy) passes through ONE warning popup; ON needs none.
// One switch in the core (`wallet_auto_opsec`), shown in Settings and on the Cash out panel.
state.autoOpsec = true;
const AUTO_OPSEC_OFF_WARNING = 'Without Auto-OPSEC your transactions will NOT be private: cash-outs pay in the next batch, ' +
  'can go to any address — even one that sent you a deposit — and can be matched to your deposits by anyone watching Bitcoin. ' +
  'Turn it back on any time.';
async function refreshAutoOpsec() {
  try { const r = await walletCore('wallet_auto_opsec'); state.autoOpsec = !!(r && r.on); } catch (_) { state.autoOpsec = true; }
  const on = state.autoOpsec;
  const set = (id, txt) => { const el = document.getElementById(id); if (el) el.textContent = txt; };
  set('sellOpsecState', on ? 'Auto-OPSEC: on' : 'Auto-OPSEC: off — not private');
  set('settingsOpsecState', on ? 'on' : 'off — not private');
  set('sellOpsecToggle', on ? 'Turn off' : 'Turn on');
  set('settingsOpsecToggle', on ? 'Turn off' : 'Turn on');
  set('sellOpsecHint', on
    ? 'Each piece targets a random batch within 24 hours. Payout may take longer.'
    : 'Pieces target the next batch. Their timing can be matched to your deposits.');
  const row = document.getElementById('sellOpsecRow'); if (row) row.classList.toggle('opsec-off', !on);
}
async function toggleAutoOpsec() {
  if (state.autoOpsec) {
    if (!(await confirmCost({ title: 'Turn off Auto-OPSEC?', confirmLabel: 'Turn off — not private', lines: [], warning: AUTO_OPSEC_OFF_WARNING }))) return;
  }
  try { await walletCore('wallet_set_auto_opsec', { on: !state.autoOpsec }); } catch (_) {}
  await refreshAutoOpsec();
  if (state.view === 'buy') { sellRecompute(); renderCashOutPlans(); }
}
function wireAutoOpsec() {
  for (const id of ['sellOpsecToggle', 'settingsOpsecToggle']) {
    const b = document.getElementById(id);
    if (b && !b._opsecWired) { b._opsecWired = true; b.addEventListener('click', toggleAutoOpsec); }
  }
  refreshAutoOpsec();
  wireNetworkChoice();
}

// Which networks this node may use. Moving between them changes how bytes travel and never touches a balance. Automatic stays on unless
// the user picks otherwise, and a manual pick says plainly what it gives up before it applies.
const NETWORK_WARNINGS = {
  tor: 'If Tor goes down or is attacked, your node stops reaching the network until Tor returns or you switch back. Your money stays safe, but payments wait. Tor also hides less than our network from someone watching the whole internet.',
  own: 'Our own network is still small. Until it reaches a thousand relays it hides you less than Tor does: your payments stay encrypted and your money stays safe, but there are fewer people to hide among.',
};
async function refreshNetworkChoice() {
  let r = null;
  try { r = await nodeRpc('/network_choice'); } catch (_) { return; }
  if (typeof r === 'string') { try { r = JSON.parse(r); } catch (_) { return; } }
  if (!r || !r.choice) return;
  state.networkChoice = r.choice;
  const seg = document.getElementById('settingsNetworkSeg');
  if (seg) seg.querySelectorAll('[data-network]').forEach((b) => b.classList.toggle('active', b.dataset.network === r.choice));
  const carrying = { tor: 'on Tor', mix: 'on our own network', none: 'looking for a network' }[r.carrying] || '';
  const picked = { auto: 'Automatic', tor: 'Tor only', own: 'Our network only' }[r.choice];
  const el = document.getElementById('settingsNetworkState');
  if (el) el.textContent = carrying ? picked + ', ' + carrying : picked;
  state.networkCrowd = { crowd: r.crowd | 0, large: r.crowd_large | 0 };
  showNetworkNotice(r);
}
// What the strip at the top of the page says, read from the node every 5 s. It speaks only when our network is carrying the wallet AND
// its crowd (relays known for a day, each an equally likely sender) is still below the node's `crowd_large`; once the crowd is large it
// goes quiet by itself. ✕ hides it until the message changes.
function networkNoticeFor(r) {
  const onOurs = r.carrying === 'mix';
  const small = !(r.crowd_large > 0 && r.crowd >= r.crowd_large);
  if (!onOurs || !small) return null;
  const crowd = (r.crowd | 0).toLocaleString();
  const size = 'It is small right now (' + crowd + ' relay' + (r.crowd === 1 ? '' : 's') + ' of the ' + (r.crowd_large | 0).toLocaleString() + ' it needs to hide you well).';
  if (r.choice === 'auto') {
    return {
      line: 'Tor is down · using our network (small: ' + crowd + ')',
      detail: 'Tor is unreachable everywhere, not just slow, so your wallet moved to MonerousD\'s own network. Your money is safe and payments keep working. ' + size + ' Your wallet moves back once Tor has been working again for a minute. You can choose a network in Settings.',
    };
  }
  return {
    line: 'Our network is small: ' + crowd + ' relays',
    detail: 'You chose MonerousD\'s own network. ' + size + ' Payments stay encrypted and your money is safe, but a watcher of the whole internet has fewer people to pick you out from until it grows. You can choose a network in Settings.',
  };
}
function showNetworkNotice(r) {
  const notice = document.getElementById('networkNotice');
  if (!notice) return;
  const msg = networkNoticeFor(r);
  const key = msg ? r.choice : ''; // not the count, so a hidden notice stays hidden while the crowd grows
  if (key !== state.networkNoticeKey) {
    state.networkNoticeKey = key;
    state.networkNoticeHidden = false;
  }
  notice.hidden = !msg || state.networkNoticeHidden;
  if (!msg) return;
  document.getElementById('networkNoticeText').textContent = msg.line;
  document.getElementById('networkNoticeDetail').textContent = msg.detail;
  if (!notice._wired) {
    notice._wired = true;
    const more = document.getElementById('networkNoticeMore');
    more.addEventListener('click', () => {
      const d = document.getElementById('networkNoticeDetail');
      d.hidden = !d.hidden;
      more.setAttribute('aria-expanded', String(!d.hidden));
    });
    document.getElementById('networkNoticeClose').addEventListener('click', () => {
      state.networkNoticeHidden = true;
      notice.hidden = true;
    });
  }
}
// The node moves between networks by itself, so what the wallet says about it is re-read all the time.
setInterval(refreshNetworkChoice, 5000);
async function chooseNetwork(choice) {
  if (choice === state.networkChoice) return;
  // Our network's warning is about its crowd, so it is only shown while the crowd is still small.
  const crowd = state.networkCrowd || { crowd: 0, large: 0 };
  const largeCrowd = crowd.large > 0 && crowd.crowd >= crowd.large;
  if (NETWORK_WARNINGS[choice] && !(choice === 'own' && largeCrowd)) {
    const names = { tor: 'Tor only', own: 'Our network only' };
    if (!(await confirmCost({ title: 'Use ' + names[choice] + '?', confirmLabel: 'Use ' + names[choice], lines: [], warning: NETWORK_WARNINGS[choice] }))) return;
  }
  try { await nodeRpc('/network_choice', { choice }); } catch (_) {}
  await refreshNetworkChoice();
}
function wireNetworkChoice() {
  const seg = document.getElementById('settingsNetworkSeg');
  if (seg && !seg._networkWired) {
    seg._networkWired = true;
    seg.addEventListener('click', (e) => {
      const b = e.target.closest('[data-network]');
      if (b) chooseNetwork(b.dataset.network);
    });
  }
  refreshNetworkChoice();
}

function cashOutInputs() {
  const text = (document.getElementById('sellAmount') || {}).value || '';
  const amount = paymentUnits(text) ? Number(text) : 0;
  const asset = state.sellAsset;
  const outside = state.sellDest === 'outside';
  const payout = outside ? ((document.getElementById('sellPayoutAddr') || {}).value || '').trim() : '';
  const fast = !state.autoOpsec; // Auto-OPSEC off = pay now (next batch); on = the random batch, always
  return { amount, asset, outside, payout, fast, net: state.net, view: state.view, mode: state.buyMode, revision:_paymentRevision };
}

// A preview and a concurrent request for confirmation may share one read. A later press
// always prices a new plan. Its price and scale already describe USDm atoms per payout atom.
let pendingCashQuote;
function cashOutQuote(form) {
  const requested = paymentUnits(String(form.amount));
  if (!requested) return Promise.reject(Error('Enter a positive amount with up to eight decimal places.'));
  const key = JSON.stringify(form);
  if (pendingCashQuote?.key === key) return pendingCashQuote.read;
  const { amount, asset, payout, fast, outside } = form;
  const row = reserveCoin(asset);
  if (!row?.usdm_cashout) return Promise.reject(Error('No verified payout route for this coin.'));
  if ((outside && !payout) || (row.usdm_destination === 'external' && (!outside || !payout))) {
    return Promise.reject(Error('Enter a receiving address on the ' + asset + ' network.'));
  }
  const read = walletCore('wallet_cash_out_quote', { usdm_amount: amount, asset, payout_to: payout, fast,
    ...(form.swapId != null ? { redeem_swap_id: form.swapId } : {}) })
    .then(q => {
      if (q?.redeem_swap_id !== form.swapId || typeof q?.review_id !== 'string' ||
          !/^(?!0{64}$)[a-f0-9]{64}$/.test(q.review_id)) {
        throw new Error('The quote does not identify this cash-out. Review it again.');
      }
      const pieceOk = p => Number.isSafeInteger(p?.burn_atomic) && p.burn_atomic > 0 &&
        Number.isSafeInteger(p.piece_atomic) && p.piece_atomic > 0 && (!outside || p.payout_to === payout);
      if (q?.asset !== asset || q.fast !== fast || q.usdm_requested !== amount ||
          !Array.isArray(q.pieces) || !q.pieces.length || q.parts_total !== q.pieces.length || !q.pieces.every(pieceOk)) {
        throw new Error('The plan does not match this cash-out.');
      }
      const burned = q.pieces.reduce((n, p) => n + p.burn_atomic, 0);
      const gross = q.pieces.reduce((n, p) => n + p.piece_atomic, 0);
      const fee = q.bitcoin_fee_sats;
      const per = 10 ** row.decimals;
      const px = Number(q.price) / q.scale * per / 1e8;
      const network = paymentUnits(String(q.network_fee_usdm));
      const remainder = q.remainder_usdm === 0 ? 0 : paymentUnits(String(q.remainder_usdm));
      if (!Number.isFinite(px) || px <= 0 || !(Number(q.price) > 0) || !(q.scale > 0) ||
          ![burned, gross, fee, network, remainder].every(Number.isSafeInteger) || fee < 0 || fee >= gross ||
          !Number.isFinite(q.network_fee_usdm) || q.network_fee_usdm <= 0 ||
          !Number.isFinite(q.remainder_usdm) || q.remainder_usdm < 0 ||
          q.app_fee_atomic !== String(BigInt(requested)/1000n) ||
          network !== 2 * q.pieces.length * paymentUnits(String(NETWORK_FEE_USD)) ||
          burned + network + remainder !== requested) {
        throw new Error('The cash-out price, amounts or fees are unavailable or inconsistent.');
      }
      return { q, per, px, decimals:row.decimals, total: gross - fee, burned: burned / 1e8, requested, network, remainder, burnAtomic:burned };
    }).finally(() => { if (pendingCashQuote?.read === read) pendingCashQuote = undefined; });
  pendingCashQuote = { key, read };
  return read;
}

function cashOutCurrent(form) {
  return JSON.stringify(form) === JSON.stringify(cashOutInputs());
}

// The plan, rendered in dollars: pieces, the delay window, what stays USDm. One line per piece.
// ⭐ A-F246: `opts.onCard` — the plan shown on a redeeming swap's card (no "Send the rest now" there: that chip is wired by the
// Sell tab's list). Each part carries its state as `data-st`, the plan's own word for it, so a reader never parses the label.
function cashOutStaged(c) {
  return ['staged', 'claimed', 'redeemed'].includes(c?.status);
}

function cashOutPlanHtml(q, opts) {
  const onCard = !!(opts && opts.onCard);
  const pieces = (q.pieces || []);
  const digits = satCoinRow(q.asset)?.decimals;
  const per = 10 ** digits;
  const coins = n => Number.isInteger(digits) && Number.isSafeInteger(n) ? atomicDecimal(n,digits) : 'Amount unavailable';
  const px = Number(q.price) / q.scale * per / 1e8;
  const usdOf = units => Number.isFinite(px) && px > 0 ? ' (' + usdText(Number(units) / per * px) + ' at quote, before fees)' : '';
  const list = pieces.map((c, i) => {
    const st = c.status || 'pending';
    // CLAIM-NEVER-STRANDS: a staged piece whose claim a node refused is still yours and is tried again by itself; say so plainly
    const refused = st === 'staged' && c.claim_refused ? '⚠ set aside and still yours; the network refused its claim (' + escapeHtml(String(c.claim_refused)) + ') — this wallet tries again by itself' : '';
    const label = st === 'redeemed' ? 'Burn recorded' : st === 'claimed' ? 'Claim submitted. Burn unverified' : refused ? refused : st === 'staged' ? 'Set aside. Keep the app open to send its private claim' : st.startsWith('failed') ? '⚠ ' + escapeHtml(st.slice(7)) : 'waiting for funds to settle';
    // pay_after is a chain time in ms (never a block height): the hours left are read from the chain's own clock, at no assumed pace
    const msLeft = Number(c.pay_after) - Number(q.chain_now_ms || 0);
    const when = Number(c.pay_after) > 0 && Number(q.chain_now_ms) > 0 ? (msLeft > 0 ? ' · eligible in about ' + (msLeft / 3600000).toFixed(1) + ' h' : ' · batch window open') : (Number(c.pay_after) === 0 ? ' · next batch' : '');
    const dest = c.payout_to ? '<code>' + escapeHtml(String(c.payout_to).slice(0, 14)) + '…</code>' : escapeHtml(sellOwnWords(q.asset).to || 'destination unavailable');
    return '<div class="cashout-piece" data-st="' + escapeHtml(st) + '"><span>Part ' + (i + 1) + ': <b>' + coins(c.piece_atomic) + ' ' + escapeHtml(q.asset) + '</b>' + usdOf(c.piece_atomic) + ' → ' + dest + '</span><span class="cashout-piece-st">' + label + when + '</span></div>';
  }).join('');
  const rem = Number(q.remainder_usdm || 0);
  return '<div class="cashout-plan" data-plan="' + escapeHtml(q.plan_id || '') + '">' +
    '<div class="cashout-head"><b>' + pieces.filter(cashOutStaged).length + ' of ' + pieces.length + ' parts set aside</b> · Payout unverified' +
    (q.fast ? ' · fast' : ' · about ' + Number(q.about_hours_left || 0).toFixed(1) + ' h left') +
(!onCard && (q.parts_pending || 0) > 0 && !q.fast && !state.autoOpsec ? ' <button class="chip" data-fast-now="' + escapeHtml(q.plan_id || '') + '">Send the rest now</button>' : '') + '</div>' +
    list + (rem > 0 ? '<div class="cashout-rem">' + rem.toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' USDm stays USDm (below the smallest piece)</div>' : '') + '</div>';
}

let _cashOutPoll = null, _cashOutRead = 0;
function stopCashOutPoll() { if (_cashOutPoll) { clearTimeout(_cashOutPoll); _cashOutPoll = null; } }
function startCashOutPoll() {
  stopCashOutPoll();
  const tick = async () => {
    if (state.view !== 'buy' || state.buyMode !== 'sell') { stopCashOutPoll(); return; }
    await renderCashOutPlans();
    _cashOutPoll = setTimeout(tick, 4000);
  };
  _cashOutPoll = setTimeout(tick, 4000);
}
async function renderCashOutPlans(fastNow) {
  const el = document.getElementById('cashOutPlans');
  if (!el) return;
  const read = ++_cashOutRead, net = state.net, revision = _paymentRevision;
  const current = () => el.isConnected && net === state.net && revision === _paymentRevision &&
    state.view === 'buy' && state.buyMode === 'sell';
  try {
    const r = await walletCore('wallet_cash_out_progress', { fast_now: fastNow || null });
    if (!current() || read !== _cashOutRead) return;
    const plans = (r && r.plans) || [];
    if (!plans.length) { el.innerHTML = ''; return; }
    el.innerHTML = '<div class="panel-head"><span>Cash-outs</span></div>' + plans.map((q) => cashOutPlanHtml(q)).join('');
    el.querySelectorAll('[data-fast-now]').forEach((b) => { b.onclick = async () => {
      if (!(await confirmCost({ title: 'Send the rest now', confirmLabel: 'Send now', lines: [feeLine()],
        warning: 'The remaining parts target the next batch. Their timing can be matched to this cash-out.' }))) return;
      if (current() && !state.autoOpsec) renderCashOutPlans(b.dataset.fastNow);
    }; });
  } catch (e) {
    if (current() && read === _cashOutRead) el.textContent = String(e?.message || e);
  }
}

// LIVE sell receive-calc: burning N USDm releases ≈ $N of reserve value → that USD ÷ the live asset price in BTC/XMR.
async function sellRecompute() {
  const el = document.getElementById('sellReceiveCalc');
  if (!el) return;
  const form = cashOutInputs();
  const { amount, asset, outside, payout, fast } = form;
  if (!reserveCoin(asset)?.usdm_cashout) {
    el.textContent = asset ? asset + ' cash-out is unavailable. No verified payout route.' : 'No USDm reserves available.';
    return;
  }
  if (!(amount > 0)) { el.textContent = 'Enter a USDm amount to see your pieces and how much ' + asset + ' you\'ll receive.'; return; }
  // XMR-CASH-OUT: an empty outside Monero address is never priced as the own wallet's plan (it was not priced at all: "Monero
  // cash-outs pay through the Monero lane")
  if (outside && !payout) { el.textContent = 'Enter a receiving address on the ' + asset + ' network.'; return; }
  el.textContent = 'Pricing your cash-out at the chain\'s certified mark…';
  try {
    const { q, px, per, total, decimals } = await cashOutQuote(form);
    if (!cashOutCurrent(form)) return;
    // A-F21 / A-F35: each Bitcoin piece arrives less its equal share of the miner fee of the payout that pays it (the reserve
    // never pays a fee). The figure is the most a piece pays at the node's current reading (alone in its payout).
    const btcFeeUnknown = asset === 'BTC' && q.bitcoin_fee_known === false;
    el.innerHTML = 'Estimated payout <b>' + atomicDecimal(total, decimals) + ' ' + escapeHtml(asset) + '</b> in <b>' + Number(q.parts_total) + ' piece' + (Number(q.parts_total) === 1 ? '' : 's') + '</b>' +
      (px ? ' <span style="opacity:.7">(' + usdText(total / per * px) + ' at the chain\'s mark)</span>' : '') +
      (Number(q.remainder_usdm) > 0 ? ' · <span style="opacity:.75">' + Number(q.remainder_usdm).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' USDm stays USDm</span>' : '') +
      (Number(q.bitcoin_fee_sats) > 0 ? ' · <span style="opacity:.75">after the Bitcoin network fee: up to ' + Number(q.bitcoin_fee_sats_per_piece).toLocaleString() + ' sats a piece' + (px ? ' (' + usdText(Number(q.bitcoin_fee_sats) / 1e8 * px) + ' in all)' : '') + ', less when pieces share a Bitcoin transaction</span>' : '') +
      (btcFeeUnknown ? ' · <span style="color:var(--warn,#e5a54b)">the Bitcoin network fee comes out of each piece; this node has no reading of that fee right now</span>' : '') +
      (asset === 'XMR' ? ' · <span style="opacity:.75">each piece arrives less its share of the Monero network fee of the payout that pays it' + (outside ? '' : ', at its own fresh address of your Monero wallet') + '</span>' : '') +
      (fast ? ' · <span style="color:var(--warn,#e5a54b)">next batch (less private)</span>' : ' · <span style="opacity:.75">scheduled for random batches within 24 h</span>') +
      (outside && !payout ? ' · <span style="color:var(--warn,#e5a54b)">enter the outside address</span>' : '');
  } catch (e) { if (cashOutCurrent(form)) el.innerHTML = '<span style="color:var(--warn,#e5a54b)">' + escapeHtml(String(e && (e.message || e)).replace(/^Error:\s*/, '')) + '</span>'; }
}

// Sell = BURN USDm → release BTC/XMR (the reverse of Buy). Spends the USDm confidentially (a real PQ nullifier spend +
// change back to self, fast folded WHIR carrier) and the bonded reserve quorum releases the crypto to the payout
// address — no single party controls it. Broadcasts a real PQ-DAG tx; live status; balance auto-falls on burn.
// CASH OUT (§BR-1/5/6): the dollars-first plan is confirmed, then the pieces burn (each a real PQ nullifier spend with
// change back to self) and the bonded reserve quorum pays each piece to its own fresh address in its drawn batch.
function burnedOf(q) { return (q.pieces || []).reduce((a, c) => a + Number(c.burn_atomic), 0) / 1e8; }
async function doCashOut() {
  const btn = document.getElementById('btnSellUsdm');
  if (!btn || btn.disabled || btn.dataset.busy) return;
  btn.dataset.busy = '1';
  try { await confirmCashOut(); }
  finally { delete btn.dataset.busy; }
}
function reviewCashOut(form, quote) {
  const { amount, asset, outside, payout, fast } = form;
  const { q, px, total, per, burned } = quote;
  const btcFeeSats = Number(q.bitcoin_fee_sats || 0); // A-F21 / A-F35: the most the pieces pay in Bitcoin miner fee at the node's current reading
  const btcFeeUnknown = asset === 'BTC' && q.bitcoin_fee_known === false;
  const recvUnits = total / per;
  return confirmCost({ title: 'Cash out ' + usdAtomicText(quote.requested) + ' of USDm to ' + asset, confirmLabel: 'Cash out',
    lines: [{ label: 'You burn', usdAtomic: quote.burnAtomic, exact: true, detail: burned.toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' USDm in ' + Number(q.parts_total) + ' piece' + (Number(q.parts_total) === 1 ? '' : 's') },
      { label: 'Estimated payout', usd: recvUnits != null && px ? recvUnits * px : null, detail: (recvUnits == null ? '?' : atomicDecimal(total, quote.decimals)) + ' ' + asset + (outside ? ' to ' + shortAddr(payout) : ' to ' + sellOwnWords(asset).to) },
      { label: 'Stays USDm', usdAtomic: quote.remainder, exact: true, detail: 'below the smallest piece — nothing is lost' },
      { label: 'Wallet fee (0.10%)', usdAtomic: q.app_fee_atomic, exact: true, detail: APP_FEE_DETAIL },
      ...(btcFeeSats > 0 ? [{ label: 'Bitcoin network fee (at most)', usd: px ? btcFeeSats / 1e8 * px : null, detail: 'up to ' + Number(q.bitcoin_fee_sats_per_piece).toLocaleString() + ' sats a piece, paid to Bitcoin miners from your pieces: each piece pays its share of the Bitcoin transaction that pays it, less when pieces share one. The fee follows Bitcoin\'s fee market until the payout is sent; a piece that would lose more than half to it waits for a lower fee.', cost: true }] : []),
      ...(btcFeeUnknown ? [{ label: 'Bitcoin network fee', usd: null, detail: 'comes out of each piece (its share of the Bitcoin transaction that pays it). This node has no reading of Bitcoin\'s fee right now, so no figure can be shown; a piece that would lose more than half to it waits for a lower fee.', cost: true }] : []),
      ...(reserveCoin(asset)?.usdm_destination === 'external' ? [{label:asset+' network fee',usd:null,detail:'The estimate is before any native network fee. Final delivery may be lower.',cost:true}] : []),
      ...(asset === 'XMR' ? [{ label: 'Monero network fee', usd: null, detail: 'comes out of each piece: its share of the fee of the Monero transaction that pays it, paid to Monero\'s miners. Each custodian refuses to sign a payout whose fee passes four times its own Monero node\'s estimate.', cost: true }] : []),
      { label: 'Network fee', usdAtomic: quote.network, exact: true, detail: 'Staging and claiming each piece', cost: true }],
    warning: WARN_IRREVERSIBLE + (fast ? ' Fast is on. The next batch is requested, so timing can be matched to this cash-out.' : ' Each piece targets a random batch within 24 hours.') + ' Keep the app open until all claims are submitted. Payout may take longer.' + (outside ? ' Check the ' + asset + ' address: a payout to a wrong address is lost, and reusing an address links your pieces.' : '') });
}

async function submitCashOut(form, quote) {
  const {amount, asset, payout, fast} = form;
  const r = await walletCore('wallet_cash_out', {usdm_amount:amount, asset, payout_to:payout,
    fast, review_id:quote.q.review_id});
  if (r?.review_id !== quote.q.review_id || r.asset !== asset || r.usdm_requested !== amount ||
      r.fast !== fast || !r.plan_id || r.parts_total !== quote.q.parts_total ||
      r.app_fee_usdm !== Number(quote.q.app_fee_atomic)/1e8 ||
      ['price','scale','network_fee_usdm','remainder_usdm','bitcoin_fee_known','bitcoin_fee_sats','bitcoin_fee_sats_per_piece']
        .some(key => r[key] !== quote.q[key]) ||
      !Array.isArray(r.pieces) || r.pieces.length !== r.parts_total ||
      r.parts_sent !== r.pieces.filter(cashOutStaged).length ||
      r.parts_pending !== r.pieces.filter(c => c?.status === 'pending').length ||
      r.pieces.some((piece, i) => {
        const p = quote.q.pieces[i];
        // Own Monero subaddresses are assigned only when the plan is recorded.
        return !piece || piece.burn_atomic !== p.burn_atomic || piece.piece_atomic !== p.piece_atomic ||
          typeof piece.payout_to !== 'string' || !piece.payout_to.trim() ||
          (piece.payout_to !== p.payout_to && !(asset === 'XMR' && !payout && p.payout_to === '')) ||
          !(cashOutStaged(piece) || piece.status === 'pending' || /^failed:/.test(piece.status));
      }) || (!payout && new Set(r.pieces.map(c => c.payout_to)).size !== r.pieces.length))
    throw Error('Cash-out status uncertain. Check your plans before trying again.');
  return r;
}

async function confirmCashOut() {
  const rows = document.getElementById('sellRows');
  const form = cashOutInputs();
  const { amount, asset, outside, payout, fast } = form;
  if (!(amount > 0)) { if (rows) rows.innerHTML = '<div class="settings-empty">Enter a USDm amount above 0.</div>'; return; }
  if (outside && !payout) { if (rows) rows.textContent = 'Enter a receiving address on the ' + asset + ' network.'; return; }
  const btn = document.getElementById('btnSellUsdm');
  let quote;
  try { quote = await cashOutQuote(form); }
  catch (e) { if (rows && cashOutCurrent(form)) rows.textContent = String(e?.message || e); return; }
  if (!cashOutCurrent(form)) return;
  if (!(await reviewCashOut(form, quote))) return;
  if (!cashOutCurrent(form)) { if (rows) rows.textContent = 'The cash-out changed. Review it again.'; return; }
  if (btn) { btn.disabled = true; btn.textContent = 'Setting aside the pieces…'; }
  if (rows) rows.innerHTML = '<div class="settings-empty">Preparing the private claims…</div>';
  const t0 = performance.now();
  try {
    const r = await submitCashOut(form, quote);
    if (!cashOutCurrent(form)) return;
    const ms = Math.round(performance.now() - t0);
    // ⭐ CASHOUT-REACH (lane eco, 2026-12-07): a piece whose staging payment failed is said in words, and a cash-out that set NOTHING
    // aside is never a ✓ (MEASURED, run 3817a2f7a0e0: "✓ 0 of 1 pieces set aside" over a staging payment refused as insufficient)
    const failed = (r.pieces || []).map((c) => String(c.status || '')).filter((s) => s.startsWith('failed')).map((s) => s.replace(/^failed:?\s*/, ''));
    const why = failed.find(Boolean) || 'its staging payment did not go through';
    if (rows && Number(r.parts_sent) === 0 && Number(r.parts_pending) === 0) {
      rows.innerHTML = '<div class="settings-empty" style="color:var(--red,#e2686b)">No piece was set aside: ' + escapeHtml(why) + '.</div>';
    } else if (rows) {
      rows.innerHTML = '<div class="card-note">' + Number(r.parts_sent) + ' of ' + Number(r.parts_total) + ' pieces set aside in ' + ms + 'ms' + (Number(r.parts_pending) > 0 ? ' — the rest follow as your change settles (this screen keeps going)' : '') + '. Payout unverified. Keep the app open until all claims are submitted.' +
        (failed.length ? ' <span style="color:var(--red,#e2686b)">' + failed.length + ' piece' + (failed.length === 1 ? '' : 's') + ' could not be set aside: ' + escapeHtml(why) + '.</span>' : '') + '</div>';
    }
    renderBalance();
    renderSwapHistory();
    renderCashOutPlans();
  } catch (e) {
    if (rows) rows.innerHTML = '<div class="settings-empty" style="color:var(--red,#e2686b)">' + escapeHtml(String(e).replace(/^Error:\s*/, '')) + '</div>';
  } finally {
    if (btn) { btn.disabled = !reserveCoin(state.sellAsset)?.usdm_cashout; btn.textContent = 'Cash out'; }
  }
}

// Reflect the current input mode on the field: the unit label + input granularity. USD mode enters dollars (default),
// ASSET mode enters the raw BTC/XMR amount. The small toggle icon flips between them for ease of use.
function applyBuyInputMode() {
  const asset = state.buyAsset;
  const usd = (state.buyInputMode || 'USD') === 'USD';
  const u = document.getElementById('buyAmountUnit'); if (u) u.textContent = usd ? 'USD' : asset;
  const inp = document.getElementById('buyAmount'); if (inp) inp.step = usd ? '0.01' : '1e-' + (reserveCoin(asset)?.decimals ?? 0);
  const tog = document.getElementById('buyUnitToggle');
  if (tog) tog.title = usd ? ('Entering a USD amount — click to enter ' + asset + ' instead')
                            : ('Entering a ' + asset + ' amount — click to enter USD instead');
}

// Input events and a concurrent press of Buy can share these reads. Never
// use a remembered holding price or a hard-coded reserve ratio for a quote.
const buyReads = new Map();
function buyTerms(asset) {
  const key = state.net + '/' + asset;
  if (!buyReads.has(key)) {
    const pending = Promise.all([walletCore('wallet_asset_price', { asset }), walletCore('wallet_governance')])
      .then(([mark, governance]) => {
        const price = mark?.usd;
        const bps = governance?.mint_ratio_bps;
        if (!confirmedWalletRead(mark) || !confirmedWalletRead(governance) ||
            mark.asset !== asset || !Number.isFinite(price) || price <= 0 || !Number.isSafeInteger(bps) || bps <= 0) {
          throw new Error('The current price or reserve requirement is unavailable.');
        }
        return { price, bps };
      }).finally(() => buyReads.delete(key));
    buyReads.set(key, pending);
  }
  return buyReads.get(key);
}

function buySelection() {
  const raw = document.getElementById('buyAmount').value;
  return {
    asset: state.buyAsset, usdMode: (state.buyInputMode || 'USD') === 'USD',
    typed: Number(raw), raw, revision:_paymentRevision, receive: state.buyGet,
    payout: document.getElementById('buyPayoutAddr')?.value.trim() || '',
    privateDeposit: state.autoOpsec, net: state.net, view: state.view, mode: state.buyMode
  };
}

async function buyAmounts(selection) {
  const { asset, typed, usdMode } = selection;
  if (!reserveCoin(asset)) throw Error('This coin has no USDm reserve.');
  const { price, bps } = await buyTerms(asset);
  const usdValue = usdMode ? typed : typed * price;
  const cryptoAmt = usdMode ? typed / price : typed;
  const usdm = usdValue / (bps / 10000);
  if (![usdValue, cryptoAmt, usdm].every(v => Number.isFinite(v) && v > 0)) {
    throw new Error('Enter a valid amount.');
  }
  return { price, usdValue, cryptoAmt, usdm, bps, reserve: (bps / 100) + '%' };
}

// LIVE receive-calc. In USD mode the typed number is dollars (auto-converted to the crypto to send at the live price);
// in ASSET mode it is the crypto amount. Either way, show — small orange — the USDm received AND the crypto to send.
async function buyRecompute() {
  const el = document.getElementById('buyReceiveCalc');
  if (!el) return;
  const selection = buySelection();
  const { asset, usdMode, typed } = selection;
  if (!(typed > 0) || !Number.isFinite(typed)) { el.textContent = 'Enter a ' + (usdMode ? 'USD' : asset) + ' amount to see how much USDm you\'ll receive.'; return; }
  el.textContent = 'Fetching live ' + asset + ' price…';
  const result = await buyAmounts(selection).catch(() => null);
  const now = buySelection();
  if (now.net !== selection.net || now.asset !== asset || now.usdMode !== usdMode ||
      now.raw !== selection.raw || now.revision !== selection.revision) return;
  if (!result) { el.textContent = 'Live quote unavailable. Try again.'; return; }
  const { price, usdValue, cryptoAmt, usdm, reserve } = result;
  const cryptoStr = cryptoAmt.toLocaleString(undefined, { maximumFractionDigits: reserveCoin(asset).decimals });
  el.innerHTML = 'Estimated mint <b>≈ ' + usdm.toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' USDm</b> ' +
    '<span style="opacity:.7">· before fees ≈ <b style="opacity:1">' + cryptoStr + ' ' + escapeHtml(asset) + '</b> ($' +
    usdValue.toLocaleString(undefined, { maximumFractionDigits: 2 }) + ' @ $' + price.toLocaleString() + ' · ' + reserve + ' reserve)</span>';
}

// Round to the nearest USDm atom once, before crossing the numeric IPC
// boundary. The amount actually payable comes from the native quote.
function depositMintUnits({asset,raw,usdMode}, {price,bps}) {
  const row = reserveCoin(asset);
  if (!row) return null;
  const places = usdMode ? 8 : row.decimals;
  const amount = ledgerUnitsAt(raw, places), mark = paymentDecimal(String(usdMode ? 1 : price));
  if (!amount || !mark || !Number.isSafeInteger(bps) || bps < 1) return null;
  const shift = 8 + mark.power - places;
  const numerator = amount * BigInt(mark.significant) * 10000n * 10n ** BigInt(Math.max(0,shift));
  const denominator = BigInt(bps) * 10n ** BigInt(Math.max(0,-shift));
  const mint = (numerator + denominator / 2n) / denominator;
  return mint > 0n && paymentUnits(potDecimal(mint)) === Number(mint) ? String(mint) : null;
}

async function reviewedCashDeposit(selection, quote, rows, requireCurrent) {
  const {asset} = selection, {price,bps,reserve} = quote;
  const mint = depositMintUnits(selection,quote);
  if (!mint) throw Error('Enter a positive amount in whole units of the selected currency.');
  const args = {asset,usdm_amount:Number(potDecimal(mint))};
  const preview = await walletCore('wallet_asset_price',{asset,mint_usdm:args.usdm_amount});
  requireCurrent();
  const deposit = confirmedWalletRead(preview) && exactDeposit(preview,asset);
  const row = reserveCoin(asset);
  if (!row || !deposit || preview.deposit_quote.decimals !== row.decimals || preview.backing_bps !== bps ||
      preview.mint_atomic !== mint || !Number.isSafeInteger(preview.cash_bps) || preview.cash_bps < 0 || preview.cash_bps > 10000 ||
      preview.fee_atomic !== String(BigInt(mint) * BigInt(preview.cash_bps) / 10000n) ||
      !bondUnits(preview.sweep_atomic) || BigInt(preview.sweep_atomic) >= BigInt(preview.deposit_quote.atomic) ||
      typeof preview.review_id !== 'string' || !/^(?!0{64}$)[0-9a-f]{64}$/.test(preview.review_id)) {
    throw Error('The deposit amount or fee could not be verified. Request a new quote.');
  }
  const sweep = atomicDecimal(preview.sweep_atomic,preview.deposit_quote.decimals);
  if (row.deposit_opsec === 'public_one_time' && selection.privateDeposit &&
      !row.deposit_pieces?.includes(preview.deposit_quote.atomic)) {
    throw Error('Choose a standard deposit amount for a one-time address.');
  }
  const lines = [{label:'You deposit',usd:Number(deposit.split(' ')[0]) * price,
    detail:deposit + ' at about ' + usdText(price) + ' per ' + asset}];
  if (preview.sweep_atomic !== '0') lines.push({label:'Sweep fee included in deposit',usd:Number(sweep)*price,
    cost:true,detail:sweep + ' ' + asset});
  lines.push({label:'You receive',usdAtomic:mint,exact:true,detail:potDecimal(mint)+' USDm ('+reserve+' reserve backing)'},
    {label:'Wallet fee ('+(preview.cash_bps/100).toFixed(2)+'%, once the deposit mints)',usdAtomic:preview.fee_atomic,
      exact:true,detail:APP_FEE_DETAIL},feeLine());
  if (!(await confirmCost({title:'Buy USDm with '+asset,confirmLabel:'Get deposit address',lines,
    warning:(row.deposit_opsec==='entry_mix' ? 'Auto-OPSEC is off. This deposit is public. Turn Auto-OPSEC on to deposit privately. ' : '') +
      (row.deposit_opsec==='public_one_time' ? 'Use this address only once. The transfer is visible on its own chain. ' : '') +
      (asset==='XMR' ? 'If a Monero deposit never mints, you can take it back to your own Monero from Swap history at any time. ' : '') +
      'Send exactly the reviewed amount on the '+asset+' network. Your sending wallet may charge a separate network fee. A wrong address or network can permanently lose your funds.'}))) {
    if (rows) rows.replaceChildren();
    return {kind:'declined'};
  }
  requireCurrent();
  const q = await walletCore('wallet_buy_swap',{...args,review_id:preview.review_id});
  requireCurrent();
  const {status,...details} = q || {};
  if (!['awaiting_deposit','awaiting_reserve'].includes(status) || !confirmedWalletRead(details) ||
      q.review_id !== preview.review_id || typeof q.swap_id !== 'string' || !q.swap_id.trim() ||
      q.reserve_ready !== (status==='awaiting_deposit') || q.then_pay != null || q.coin_atomic != null ||
      (q.reserve_ready && (typeof q.deposit_address !== 'string' || !q.deposit_address.trim())) ||
      q.backing_pct !== bps/100 || q.usdm_out !== args.usdm_amount || exactDeposit(q,asset) !== deposit) {
    throw Error('The order does not match your review. Check Swap history before sending.');
  }
  state.activeSwap = q.swap_id;
  if (rows) {
    const badge = document.getElementById('buyBackingBadge'); if (badge) badge.textContent = reserve;
    renderSwapCard(q);
    renderSwapHistory();
  }
  startSwapPoll(q.swap_id);
  return {kind:'deposit',swap:q};
}

// Generate + persist a tracked swap. Convert the typed amount (USD or crypto) → the USDm the user receives.
async function doBuyQuote() {
  const rows = document.getElementById('buyRows');
  const button = document.getElementById('btnBuyQuote');
  if (button.disabled) return;
  const selection = buySelection();
  const { typed, asset, usdMode } = selection;
  if (!(typed > 0) || !Number.isFinite(typed)) { rows.innerHTML = '<div class="settings-empty">Enter a ' + (usdMode ? 'USD' : escapeHtml(asset)) + ' amount above 0.</div>'; return; }
  const requireCurrent = () => {
    const now = buySelection();
    if (state.openingWallet || Object.keys(selection).some(k => selection[k] !== now[k])) throw new Error('The details changed. Review the new quote before continuing.');
  };
  button.disabled = true;
  rows.innerHTML = '<div class="settings-empty">Preparing your swap…</div>';
  try {
    const quote = await buyAmounts(selection);
    requireCurrent();
    const { price, cryptoAmt } = quote;
    if (selection.receive === 'COIN') { await doCoinSwap(selection, quote, rows, requireCurrent); return; }
    // §BR-6: with Auto-OPSEC on (the default) a Bitcoin deposit is made private on its own — the entry mix
    if (reserveCoin(asset)?.deposit_opsec === 'entry_mix' && selection.privateDeposit) { await doPrivateBtcDeposit(cryptoAmt, price, rows, requireCurrent); return; }
    await reviewedCashDeposit(selection,quote,rows,requireCurrent);
  } catch (e) {
    rows.innerHTML = '<div class="settings-empty">Swap unavailable: ' + escapeHtml(e && (e.message || e)) + '</div>';
  } finally {
    button.disabled = false;
  }
}
// ⭐ §BR-15 + §18.14 TRADE SAT: buy with Bitcoin or Monero, sell for either, any time, every cost in dollars first.
// §18.10 THE MAXIMUM PRICE: each buy names how far above the last price it will pay (+2 %, +10 %, +50 %, or no maximum) — sealed like its amount.
function satMaxBucket() {
  const sel = document.getElementById('buySatMax');
  const v = sel ? parseInt(sel.value, 10) : NaN;
  return Number.isInteger(v) ? v : 1;
}
function satCoin() { return state.satCoin || 'BTC'; }
function coinText(v, coin) { return Number(v).toLocaleString(undefined, { maximumFractionDigits: coin === 'XMR' ? 8 : 8 }) + ' ' + coin; }
function satText(v) { return Number(v).toLocaleString(undefined, { maximumFractionDigits: 4 }) + ' SAT'; }
// The coin's dollar price from the chain's mark; null when the chain holds no mark yet (trading never needs one: a pool reads no mark, only these dollar labels do).
async function satCoinUsd(coin) {
  try { const p = await walletCore('wallet_asset_price', { asset: coin }); const u = Number(p.usd); return u > 0 ? u : null; } catch (_) { return null; }
}
function satMaxWords(b, usd) {
  const k = satMaxBucket();
  const p = (b.max_prices || [])[k];
  if (p == null) return 'with no maximum price';
  return 'only up to ' + (usd ? usdText(Number(p) * usd) : coinText(p, b.coin)) + ' per SAT (+' + (b.max_percent || [])[k] + '%)';
}
function launchPoolWords(b) {
  const d = Number(b.launch_donation_sat || 0);
  return d > 0 ? 'The launch pools hold ' + d.toLocaleString() + ' SAT donated publicly and locked for ever: no key can withdraw them, so they can never be emptied or pulled. ' : '';
}
function wireSatForm() {
  const f = document.getElementById('satForm');
  if (!f || f._wired) { syncSatForm(); return; }
  f._wired = true;
  state.satCoin = state.satCoin || 'BTC';
  state.satSide = state.satSide || 'buy';
  state.satInput = state.satInput || 'USD';
  satPoolButtons();
  document.querySelectorAll('#satSideSeg .seg-btn').forEach((b) => { b.onclick = () => { state.satSide = b.dataset.side; syncSatForm(); }; });
  document.getElementById('satUnitToggle').onclick = () => { state.satInput = state.satInput === 'USD' ? 'COIN' : 'USD'; syncSatForm(); };
  document.getElementById('satAmount').addEventListener('input', satRecompute);
  document.getElementById('buySatMax').addEventListener('change', satRecompute);
  bindSwapAction('btnSatGo', doSatGo);
  syncSatForm();
}
// ⭐ ONE ROW — THE TRADE SAT TAB'S POOLS (lane eco, 2026-12-07; user that day: "the milestones MUST include all of our supported assets
// and swaps … dont cut corners by just including btc and xmr"). MEASURED before: index.html drew two buttons, SAT / Bitcoin and SAT /
// Monero, while the chain keeps a SAT pool for every coin of its table (`bridge_assets::COINS` pairs 0-4) and the core's sell and buy
// take any of them (`defi_buy::pair_of`). Now the buttons are the core's coin table (`wallet_bridge_coins`, `pool` = the row has a SAT
// pool): a coin the bridge gains is a pool on this tab the day its row is, and nothing here names a coin.
function satCoinRow(sym) { return BRIDGE_COINS.find((c) => c.sym === sym) || null; }
function hasSatPool(row) { return row?.pool === true; }
function satCoinName(sym) { const r = satCoinRow(sym); return (r && r.name) || sym; }
async function satPoolButtons() {
  const seg = document.getElementById('satCoinSeg'); if (!seg) return;
  try { await loadBridgeCoins(); } catch (e) { seg.innerHTML = '<div class="settings-empty">' + escapeHtml(String((e && e.message) || e)) + '</div>'; return; }
  const pools = BRIDGE_COINS.filter(hasSatPool);
  if (!pools.some((c) => c.sym === state.satCoin)) state.satCoin = pools.length ? pools[0].sym : state.satCoin;
  seg.innerHTML = pools.map((c) => '<button class="seg-btn' + (c.sym === state.satCoin ? ' active' : '') + '" data-coin="' + escapeHtml(c.sym) + '">' +
    '<img class="seg-coin" src="' + escapeHtml(COIN_LOGO[c.sym] || 'assets/coins/' + c.sym + '.svg') + '" alt="" width="16" height="16"> SAT / ' + escapeHtml(c.name) + '</button>').join('');
  seg.querySelectorAll('.seg-btn').forEach((b) => { b.onclick = () => { state.satCoin = b.dataset.coin; syncSatForm(); startSatChart(); }; });
  syncSatForm();
}
function syncSatForm() {
  const coin = satCoin();
  const sell = state.satSide === 'sell';
  const usdEntry = !sell && state.satInput === 'USD';
  document.querySelectorAll('#satCoinSeg .seg-btn').forEach((x) => x.classList.toggle('active', x.dataset.coin === coin));
  document.querySelectorAll('#satSideSeg .seg-btn').forEach((x) => x.classList.toggle('active', x.dataset.side === state.satSide));
  document.getElementById('satAmountLabel').textContent = sell ? 'You sell' : 'You pay';
  document.getElementById('satAmountUnit').textContent = sell ? 'SAT' : usdEntry ? 'USD' : coin;
  document.getElementById('satAmount').step = usdEntry ? '0.01' : '0.00000001';
  document.getElementById('satUnitToggle').classList.toggle('hidden', sell);
  document.getElementById('buySatMaxRow').classList.toggle('hidden', sell);
  const pay = document.getElementById('satPayout');
  pay.classList.toggle('hidden', !sell);
  // ⭐ SAT-SELL-OWN-VAULT (lane o1, 2026-12-02): an empty Bitcoin address is this wallet's own vault, a fresh address for every piece —
  // the private default the wallet core takes (`defi_buy.rs coin_payout_to`), and the only Bitcoin payout Auto-OPSEC (on by default)
  // allows: it refuses every piece to ONE outside address (`defi_buy::payout_rule`). Before, this page refused an empty
  // address, so with the defaults a Bitcoin sell could never go out.
  // ⭐ ONE ROW (lane eco, 2026-12-07): an empty address is the person's OWN holding of every coin, the payout a swap's second leg already
  // takes (`holdings::own_home_address`; `defi_buy::coin_payout_to`): Bitcoin a fresh address of the own vault a piece, every other coin
  // the holding's own address under the person's own key. MEASURED before: a Monero sell refused an empty address, and an Ether or SOL
  // sell refused every address with Auto-OPSEC on (its default), so with the defaults SAT could not be sold for either.
  pay.placeholder = 'Leave empty to receive in this wallet, under your own ' + satCoinName(coin) + ' key, or enter a ' + satCoinName(coin) + ' address';
  document.getElementById('btnSatGo').textContent = sell ? 'Sell SAT for ' + coin : 'Buy SAT with ' + coin;
  document.getElementById('satUnitCoin').textContent = coin;
  satWholeNotes();
  satRecompute();
}
// ⭐ SAT-ONLY-HOLDER (lane o1, 2026-12-02; docs/SAT-PRIV-ONE-PAYMENT-SHAPE-DEEP-AUDIT-20261202.md): a sell spends ONE note of exactly
// its amount (`defi_buy.rs place_order_kind`, §18.12), with no USDm fee; any other amount first makes that note by one private payment
// to this wallet, which pays its network fee in USDm (SAT-PRIV: every payment pays it in USDm). So a wallet holding mined SAT and no
// USDm can sell a WHOLE note: the form offers each spendable note (largest first, at most 8: the balance's `whole_notes_atomic`) as a
// one-tap amount, and says plainly, before anything is spent, when a typed amount would need USDm this wallet does not hold.
// ⭐ A-F306 (lane speed5-tests, 2026-12-10): ONE whole-note rule for every form that spends SAT through an order — the Trade SAT tab's
// sell and the Earn page's SAT deposit (`earn_deposit_blocking` places ONE order of exactly the typed amount, `place_or_prepare_kind`,
// so a partial amount first makes its exact note by a payment that pays USDm). MEASURED why: netsim ui-live-coin-swaps d50110b67 —
// a wallet that swapped held BTC to SAT (298.4469 SAT, its one note) and deposited half on the Earn page was told "this wallet holds
// no USDm that can pay it" after the confirmation, with no way offered on that page: the Earn form had no whole-note amounts.
let _satWhole = { notes: [], usdm: 0 };
const WHOLE_FORMS = {
  sat: { box: 'satWholeNotes', input: 'satAmount', verb: 'sell', shown: () => state.satSide === 'sell', after: () => satRecompute() },
  earn: { box: 'earnWholeNotes', input: 'earnAmount', verb: 'deposit', shown: () => earnSide() !== 'coin', after: () => earnRecompute() },
};
function satAtomicValue(a) { return potDecimal(a); }
// ⭐ A-F306 SAT-SPLIT (lane speed5-tests, 2026-12-10): the core spends the smallest note that covers an order and lays the rest back
// as change (`defi_buy.rs plain_order_input`, the order proof's change), so ANY amount up to one note needs no USDm; only an amount
// above every note first joins notes by a payment, which pays USDm. `whole_notes_atomic` lists the largest notes, so its first is
// the most one order can spend. ONE rule, the core's: a note at least the amount.
function satOneNote(typed) {
  const units = validatorSatUnits(String(typed));
  return !!units && _satWhole.notes.some(n=>BigInt(n)>=units);
}
let wholeNoteRead = 0;
async function wholeNotes(form, snapshot) {
  const f = WHOLE_FORMS[form];
  const request = ++wholeNoteRead, session = state.holdings;
  const box = document.getElementById(f.box); if (!box) return;
  if (!f.shown()) { box.classList.add('hidden'); box.innerHTML = ''; return; }
  const b = await (snapshot || walletCore('wallet_balance')).catch(() => null);
  if (session !== state.holdings || request !== wholeNoteRead) return;
  if (!walletReplyOk(b) || b.balance_verified === false || b.verdict === 'degraded' || (snapshot && !verifiedHomeRead(b)) ||
      (form==='sat' && (b.balance_verified!==true || b.verdict!=='verified'))) {
    _satWhole = {notes:[], usdm:0};
    box.classList.add('hidden'); box.replaceChildren(); return;
  }
  const k = satTagHex();
  const values = k && b.whole_notes_atomic?.[k];
  const notes = Array.isArray(values) ? values.map(n=>Number.isSafeInteger(n) ? String(n) : n) : [];
  if (notes.some((n,i)=>!bondUnits(n) || n==='0' || (i>0 && BigInt(n)>BigInt(notes[i-1])))) {
    _satWhole = {notes:[], usdm:0};
    box.classList.add('hidden'); box.replaceChildren(); return;
  }
  _satWhole = { notes, usdm: Number(b.usdm || 0) };
  if (!notes.length || !f.shown()) { box.classList.add('hidden'); box.innerHTML = ''; return; }
  // a chip names its note to the last digit (satText rounds to 4): the amount it sets is exactly the note's
  box.innerHTML = '<div class="sat-notes-head">Your SAT notes — ' + (f.verb === 'sell' ? 'selling' : 'depositing') + ' any amount up to one note needs no USDm fee</div>' +
    notes.map((a) => '<button type="button" class="chip" data-sat-atomic="' + a + '">' + escapeHtml(satAtomicValue(a)) + ' SAT</button>').join('');
  box.classList.remove('hidden');
  box.querySelectorAll('[data-sat-atomic]').forEach((c) => {
    c.onclick = () => { document.getElementById(f.input).value = satAtomicValue(c.dataset.satAtomic); f.after(); };
  });
  markWhole(form);
  return _satWhole;
}
function markWhole(form) {
  const f = WHOLE_FORMS[form];
  const a = validatorSatUnits(document.getElementById(f.input)?.value || '')?.toString();
  document.querySelectorAll('#' + f.box + ' [data-sat-atomic]').forEach((c) => c.classList.toggle('chip-primary', c.dataset.satAtomic === a));
}
function satWholeNotes() { return wholeNotes('sat'); }
function satMarkWhole() { markWhole('sat'); }
// ⭐ SAT-WAIT-WORDS (lane o1, 2026-12-02): what the core did with an order, in its own words. `place_or_prepare_kind` (defi_buy.rs)
// answers `placed` (sent), `preparing` with no `waiting` (an exact note is being made by a payment to oneself) or `preparing` WITH
// `waiting` (nothing made, nothing spent: the order waits for the pool — its key still forming on a young chain, a handover, the
// deposit batch — and goes out on its own). READ: this page said "Making a note of exactly this amount" for all three non-sent cases,
// which is false for a whole note waiting on the pool's key (`seal_epoch` null on a fresh rig, run 37).
function satPlacedWords(r, what, sent) {
  if (r && r.waiting === 'deposit_batch') return 'Your ' + what + ' waits for the pool\'s next deposit batch, then goes out on its own. Nothing is spent until then.';
  if (r && r.waiting) return 'Your ' + what + ' waits a moment for the pool to take orders, then goes out on its own. Nothing is spent until then.';
  if (r && r.preparing) return 'Making a note of exactly this amount (one private payment to yourself), then the ' + what + ' goes out on its own.';
  return sent;
}
// What a sell of `sat` that no one note covers costs first, in words; '' when one note covers it.
function satPartWords(sat, verb = 'sell') {
  if (satOneNote(sat)) return '';
  return _satWhole.usdm > 0
    ? 'This amount is more than any one of your notes: it first joins your notes by one private payment to yourself, which pays a small network fee in USDm.'
    : 'This amount is more than any one of your notes, and joining them pays a network fee in USDm, which this wallet does not hold. ' + verb.charAt(0).toUpperCase() + verb.slice(1) + ' at most ' + satAtomicValue(_satWhole.notes[0] || '0') + ' SAT (your largest note) with no USDm fee.';
}
// The coin amount the form states, from dollars or the coin; `null` when it asks for dollars and the chain holds no mark.
async function satTypedCoin(typed, coin) {
  const places = satCoinRow(coin)?.decimals;
  if (!Number.isInteger(places) || places < 0 || places > 18) throw new Error('Coin precision unavailable.');
  let text = String(typed).trim();
  if (state.satInput === 'USD') {
    const usd = await satCoinUsd(coin);
    if (!usd) return null;
    text = dollarsToCoin(text, usd, places);
  }
  const units = ledgerUnitsAt(text, places);
  if (!units || units > BigInt(Number.MAX_SAFE_INTEGER) || ledgerUnitsAt(String(Number(text)), places) !== units)
    throw new Error('Enter a positive amount in whole ' + coin + ' base units.');
  return Number(text);
}
function quotedPoolInput(book, coin, amount) {
  const places = satCoinRow(coin)?.decimals;
  const units = ledgerUnitsAt(String(amount), places);
  if (!units || book?.coin !== coin || book.coin_decimals !== places || book.quote_input_atomic !== String(units))
    throw new Error('The pool quote changed. Review the amount again.');
  return atomicDecimal(units, places) + ' ' + coin;
}
// A sell estimate uses the native claim's rounded fee and payout. Only USD approximations use Number.
function satEstimate(book, coin, amount, usd) {
  const q=book?.sell, places=book?.coin_decimals, known=satCoinRow(coin)?.decimals;
  const priceWord=v=>typeof v==='string' && /^[1-9]\d{0,38}$/.test(v) && BigInt(v)<(1n<<128n);
  if (!walletReplyOk(book) || book.coin!==coin || !Number.isInteger(places) || places<0 || places>18 ||
      (known!=null && known!==places) || !amount || q?.sat_atomic!==String(amount) ||
      ![q.fee_atomic,q.net_atomic,q.coin_atomic].every(v=>bondUnits(v) && v!=='0') ||
      !priceWord(q.price_num) || !priceWord(q.price_den) ||
      BigInt(q.net_atomic)+BigInt(q.fee_atomic)!==amount ||
      BigInt(q.net_atomic)*BigInt(q.price_num)/BigInt(q.price_den)!==BigInt(q.coin_atomic)) return null;
  const mark=Number.isFinite(usd) && usd>0 ? usd/10**places : null;
  const rate=Number(q.price_num)/Number(q.price_den);
  return {payout:atomicDecimal(q.coin_atomic,places)+' '+coin, fee:q.fee_atomic,
    grossUsd:mark && Number(amount)*rate*mark, feeUsd:mark && Number(q.fee_atomic)*rate*mark,
    paidUsd:mark && Number(q.coin_atomic)*mark};
}
let satPreviewRead=0;
async function satRecompute() {
  const el = document.getElementById('satReceive'); if (!el) return;
  const field=document.getElementById('satAmount'), text=field.value, side=state.satSide, coin=satCoin();
  const read=++satPreviewRead, session=state.holdings, net=state.net, input=state.satInput;
  const current=()=>read===satPreviewRead && text===field.value && coin===satCoin() && side===state.satSide &&
    input===state.satInput && net===state.net && session===state.holdings && el.isConnected;
  const typed=side==='sell' ? validatorSatUnits(text) : text;
  if (side === 'sell') satMarkWhole();
  if (!(typed > 0)) { el.textContent = 'Enter an amount to see what you\'ll receive.'; return; }
  el.textContent='Checking the pool quote…';
  try {
    if (side === 'sell') {
      const [usd,b]=await Promise.all([satCoinUsd(coin),walletCore('wallet_defi_book',{coin,quote_coin:0,quote_sat:potDecimal(typed)})]);
      if (!current()) return;
      const q=satEstimate(b,coin,typed,usd);
      if (!q) { el.textContent='No positive payout could be verified at the last price.'; return; }
      const part = _satWhole.notes.length ? satPartWords(text) : '';
      el.innerHTML = 'Estimated payout <b>≈ '+escapeHtml(q.payout)+'</b>'+escapeHtml(earnDollars(q.paidUsd))+
        ' at the last price. Included pool fee if filled is '+escapeHtml(bondAmount(q.fee)+earnDollars(q.feeUsd))+'.'+
        (part ? '<div class="card-note' + (_satWhole.usdm > 0 ? '' : ' warn') + '">' + escapeHtml(part) + '</div>' : '');
    } else {
      const c = await satTypedCoin(typed, coin);
      if (!current()) return;
      if (c == null) { el.textContent = 'The chain has no dollar price for ' + coin + ' right now: enter the amount in ' + coin + ' instead (⇅).'; return; }
      const b = await walletCore('wallet_defi_book', { coin, quote_coin: c, quote_sat: 0 });
      if (!current()) return;
      el.innerHTML = 'You\'ll receive <b>≈ ' + escapeHtml(satText(b.quote_sat)) + '</b> <span style="opacity:.7">· pay ' + escapeHtml(quotedPoolInput(b, coin, c)) + ' at the last price</span>';
    }
  } catch (_) { if (current()) el.textContent = 'The SAT market could not be read — try again.'; }
}
async function doSatGo() {
  const rows = document.getElementById('satRows');
  if (satSale || state.openingWallet) return;
  if (state.satSide === 'sell') {
    await doSellSat(document.getElementById('satAmount').value, rows);
    return;
  }
  const typed = document.getElementById('satAmount').value.trim();
  if (!(typed > 0)) { rows.innerHTML = '<div class="settings-empty">Enter an amount above 0.</div>'; return; }
  try {
    await doBuySat(typed, rows);
  } catch (e) { rows.innerHTML = '<div class="settings-empty">' + escapeHtml(String(e && e.message || e)) + '</div>'; }
  startSatPoll();
}
// Buy: coin this wallet already holds goes straight in; otherwise a deposit (private first with Auto-OPSEC on) mints it, with no backing ratio and no price read.
async function doBuySat(typed, rows) {
  const coin = satCoin();
  const c = await satTypedCoin(typed, coin);
  if (c == null) { rows.innerHTML = '<div class="settings-empty">The chain has no dollar price for ' + coin + ' right now: enter the amount in ' + coin + ' instead (⇅).</div>'; return; }
  const usd = await satCoinUsd(coin);
  const b = await walletCore('wallet_defi_book', { coin, quote_coin: c, quote_sat: 0 });
  if (!b.open) { rows.innerHTML = '<div class="settings-empty">The SAT market is not open on this chain yet.</div>'; return; }
  const reviewed = quotedPoolInput(b, coin, c);
  if (!bondUnits(b.coin_held_atomic)) throw new Error('The pool balance is unavailable.');
  const held = BigInt(b.coin_held_atomic) >= BigInt(b.quote_input_atomic);
  if (!held && coin === 'BTC' && state.autoOpsec) { await doBuySatPrivate(c, usd, rows); return; }
  // ONE ROW: an ACCOUNT chain's deposit defence (its row's `deposit_opsec` = public_one_time, `bridge_assets::DepositOpsec`) is the
  // held coin's own swap in the coin's standard pieces, each from the person's own key to its own one-time address — never one deposit
  // of the typed amount from outside, which names the sender and the amount on a public chain
  const row = satCoinRow(coin);
  if (!held && row && row.deposit_opsec === 'public_one_time' && state.autoOpsec) { await doBuySatFromHolding(coin, c, rows); return; }
  const dollars = usd ? c * usd : 0;
  const px = Number(b.price_coin_per_sat || 0);
  if (!(await confirmCost({ title: 'Buy SAT with ' + coin, confirmLabel: held ? 'Buy SAT' : 'Get deposit address',
    lines: [{ label: held ? 'You pay' : 'You deposit', usd: dollars, detail: reviewed + (held ? ' from this wallet' : '') },
      { label: 'You receive', usd: dollars, detail: '≈ ' + satText(b.quote_sat) + ' at the last price, ' + (usd ? usdText(px * usd) : coinText(px, coin)) + ' per SAT' },
      { label: 'Maximum price', usd: 0, detail: satMaxWords(b, usd) + ' — above it the order does not fill and your ' + coin + ' comes back' }],
    warning: (!held && coin === 'BTC' ? 'Auto-OPSEC is off: this deposit is NOT private — anyone can see your Bitcoin reached the reserve (your SAT order itself stays private). Turn Auto-OPSEC on to deposit privately. ' : '') +
      (!held && coin === 'XMR' ? 'If a Monero deposit never mints, you can take it back to your own Monero from Swap history at any time. ' : '') +
      'Your order fills at the next batch\'s clearing price, one price for every order in it, so a large batch can move it from the last one shown. If the batch does not settle, your ' + coin + ' comes back on its own. ' + launchPoolWords(b) +
      (held ? '' : 'Send exactly the amount shown, on the ' + coin + ' network, to that address only.') }))) {
    rows.innerHTML = ''; return;
  }
  if (held) {
    const r = await walletCore('wallet_buy_sat', { coin, amount: c, max_bucket: satMaxBucket() });
    rows.innerHTML = '<div class="settings-empty">' + satPlacedWords(r, 'order', 'Order sent. It fills in the next batch, and your SAT arrives here.') + '</div>';
    return;
  }
  const q = await walletCore('wallet_buy_sat_deposit', { coin, amount: c, max_bucket: satMaxBucket() });
  renderSatDeposit(q, coin, rows);
}
// ⛔ ONE DEPOSIT BLOCK (user 2026-11-28: "the borrow page has a overlapping wallet address thats missing the qr code"). Every page that
// asks for a deposit on another chain shows it the same way the Buy page does: what to send, a scannable QR (a BIP21 `bitcoin:` /
// `monero:` URI), the address in a wrapping box (never a two-column row a 40-character address runs over), a Copy button and a note.
// Read: Borrow (`doBorrow`) and the SAT deposit (`renderSatDeposit`) drew a `.settings-row` with no QR; the Buy page drew this.
function depositBlockHtml(sendLine, address, note) {
  return '<div class="dep-block">' +
    '<div class="field-label" style="margin-top:12px">' + escapeHtml(sendLine) + '</div>' +
    (address ? '<div class="dep-qr" data-dep-qr title="Scan to pay from your wallet"></div>' +
      '<pre class="addr-box selectable">' + escapeHtml(address) + '</pre>' +
      '<button class="btn btn-ghost full" data-dep-copy="' + escapeHtml(address) + '">Copy address</button>'
      : '<div class="card-note">Waiting for the reserve address…</div>') +
    (note ? '<div class="card-note">' + escapeHtml(note) + '</div>' : '') + '</div>';
}
function fillDepositBlock(box, coin, address) {
  if (!box || !address) return;
  const uri = ({ XMR: 'monero:', ETH: 'ethereum:', SOL: 'solana:', ZEC: 'zcash:' }[String(coin || '').toUpperCase()] || 'bitcoin:') + address;
  const qrBox = box.querySelector('[data-dep-qr]');
  walletCore('wallet_qr_svg', { data: uri })
    .then((svg) => { if (qrBox?.isConnected) qrBox.innerHTML = sanitizeHtml(svg); })
    .catch(() => {});
  const c = box.querySelector('[data-dep-copy]');
  if (c) c.onclick = () => { depCopy(c.dataset.depCopy); c.textContent = 'Copied ✓'; };
}
function depCopy(text) {
  try { if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).catch(() => {}); } catch (_) {}
  try {
    const ta = document.createElement('textarea');
    ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select(); document.execCommand('copy'); document.body.removeChild(ta);
  } catch (_) {}
}
function renderSatDeposit(q, coin, rows) {
  const deposit = exactDeposit(q, coin);
  if (!deposit || !needsExternalDeposit(q)) {
    rows.textContent = 'Exact deposit instructions unavailable. Do not send funds.';
    return;
  }
  rows.innerHTML = depositBlockHtml('Send exactly ' + deposit + ' to', q.deposit_address,
    'Your order goes out on its own once the deposit confirms and mints, and your SAT arrives here.');
  fillDepositBlock(rows, coin, q.deposit_address);
}
// Bitcoin with Auto-OPSEC: the private deposit (its rounds and mints), then one sealed order per minted note, placed on their own. Every cost in dollars first.
async function doBuySatPrivate(btc, usd, rows) {
  const q = await walletCore('wallet_mix_quote', { btc });
  const fees = Number(q.bitcoin_fees_btc), vault = Number(q.left_in_vault_btc);
  const netBtc = Math.max(0, Math.round(btc * 1e8) - Math.round(fees * 1e8) - Math.round(vault * 1e8)) / 1e8;
  const b = await walletCore('wallet_defi_book', { coin: 'BTC', quote_coin: netBtc, quote_sat: 0 });
  const px = usd || 0;
  if (!(await confirmCost({ title: 'Buy SAT with Bitcoin, privately', confirmLabel: 'Get my private deposit address',
    lines: [{ label: 'You send', usd: btc * px, detail: coinText(btc, 'BTC') + ' from any wallet or exchange' },
      { label: 'You receive', usd: netBtc * px, detail: '≈ ' + satText(b.quote_sat) + ' at the last price' },
      { label: 'Bitcoin network fees', usd: fees * px, detail: 'paid to Bitcoin miners; the mixing itself is free' },
      { label: 'Stays in your Bitcoin vault', usd: vault * px, detail: 'under 0.0001 BTC is not deposited' },
      { label: 'Maximum price', usd: 0, detail: satMaxWords(b, usd) + ' — above it the order does not fill and your Bitcoin comes back' }],
    warning: 'Making your deposit private takes about ' + Math.ceil(Number(q.minutes)) + ' min with this wallet open; your SAT orders are placed on their own when it mints and fill at that batch\'s clearing price.' }))) {
    rows.innerHTML = ''; return;
  }
  const r = await walletCore('wallet_buy_sat_private_btc', { max_bucket: satMaxBucket() });
  state.mixPlanId = r.plan && r.plan.plan_id;
  renderMixPlans([r.plan]);
  startMixPoll();
}
// ⭐ ONE ROW — BUY SAT FROM THE PERSON'S OWN HOLDING of an account-chain coin (lane eco, 2026-12-07): the same command the coin's own
// Swap panel calls (`wallet_<coin>_swap_quote` / `wallet_<coin>_swap` with `to` SAT, holdings.rs), named from the row's ticker, so the
// Trade tab and the Assets row are ONE path. Every cost in dollars first where the coin has a dollar figure; what stays held is named.
async function doBuySatFromHolding(coin, amount, rows) {
  const k = coin.toLowerCase();
  const name = satCoinName(coin);
  const n = (v) => Number(v || 0).toLocaleString(undefined, { maximumFractionDigits: 9 });
  let q;
  try { q = checkedSwapQuote(await walletCore('wallet_' + k + '_swap_quote', { to: 'SAT', [k]: amount }),
    'SAT', k, amount, satCoinRow(coin)?.decimals ?? 9); }
  catch (e) {
    rows.innerHTML = '<div class="settings-empty">' + escapeHtml(String((e && e.message) || e) + ' — with Auto-OPSEC on, ' + name + ' buys SAT from your own ' + name +
      ' in this wallet (Assets → ' + name + ' → Receive first). Nothing was spent.') + '</div>';
    return;
  }
  const lines = [
    { label: 'You pay', usd: q.swap_usd, detail: n(q['swap_' + k]) + ' ' + coin + ' from your own key, in ' + q.pieces_n + ' standard piece' + (q.pieces_n === 1 ? '' : 's') + ', each to its own one-time address' },
    { label: 'You receive', usd: q.swap_usd, detail: 'SAT at the batch clearing price' },
    pieceFeeLine(q, coin, k, name, n),
  ];
  pushAppFee(lines, q);
  if (Number(q['kept_' + k]) > 0) lines.push({ label: 'Stays in your ' + name, usd: null, detail: n(q['kept_' + k]) + ' ' + coin + ' under the smallest piece; it stays yours' });
  if (!(await confirmCost({ title: 'Buy SAT with ' + coin, confirmLabel: 'Buy SAT', lines,
    warning: (q.swap_usd != null ? '' : 'No dollar price available for ' + coin + ' on this chain yet: the amounts above are in ' + coin + '. ') +
      'The ' + name + ' leaves your key for the bridge\'s vault and cannot be called back. Each piece settles in its batch at the clearing price; a batch that does not fill gives back what went in.' }))) {
    rows.innerHTML = ''; return;
  }
  rows.innerHTML = '<div class="settings-empty">Sending each piece from your own ' + escapeHtml(name) + ' key to the bridge…</div>';
  const r = await submitHoldingSwap('wallet_' + k + '_swap', k, amount, q);
  const p = (r.pieces || []).length;
  rows.innerHTML = '<div class="settings-empty">✓ ' + p + ' piece' + (p === 1 ? '' : 's') + ' sent from your own ' + escapeHtml(name) + ' key · SAT settlement pending.</div>';
}
// Sell: the same sealed order spending SAT; once it clears the wallet burns the coin and custody pays the address. A pool with no coin to pay returns the SAT.
let satSale = null;
function satSaleStatus(r,coin,amount,to,oneNote,fee) {
  if (!walletReplyOk(r) || r.coin!==coin || r.amount_atomic!==String(amount) || r.payout_to!==to ||
      r.fee_if_filled_atomic!==fee) return null;
  if (r.placed===true && (r.preparing===undefined || r.preparing===false) && r.waiting==null)
    return 'Sell sent. ' + bondAmount(amount) + ' for ' + coin + ' · settlement pending.';
  if (r.placed!==false || r.preparing!==true) return null;
  if (r.waiting==='moment' || r.waiting==='deposit_batch' || (!oneNote && r.waiting==null))
    return satPlacedWords(r,'sell','');
  return null;
}
async function doSellSat(text, rows) {
  const coin=satCoin(), name=satCoinName(coin), amount=validatorSatUnits(text);
  const field=document.getElementById('satPayout'), to=field.value.trim(), btn=document.getElementById('btnSatGo');
  const say=msg=>{ rows.innerHTML='<div class="settings-empty">'+escapeHtml(msg)+'</div>'; };
  if (satSale || btn.disabled || state.openingWallet) return;
  if (!amount) return say('Enter a positive SAT amount in whole base units.');
  const sat=potDecimal(amount), session=state.holdings, network=state.net, revision=_paymentRevision;
  const ticket=satSale={}, opsec=state.autoOpsec;
  const current=()=>satSale===ticket && !state.openingWallet && network===state.net &&
    session===state.holdings && revision===_paymentRevision && rows.isConnected;
  const changed=()=>state.satSide!=='sell' || satCoin()!==coin || field.value.trim()!==to ||
    text!==document.getElementById('satAmount').value || opsec!==state.autoOpsec;
  btn.disabled=true;
  let invoked=false;
  try {
    say('Checking SAT and the pool quote…');
    const notes=await satWholeNotes();
    if (!current()) return;
    if (!notes || changed()) return say('Cannot verify the selected SAT notes. Nothing was submitted.');
    const whole=satOneNote(sat), exact=notes.notes.includes(String(amount));
    if (!whole && !(notes.usdm>0)) return say(satPartWords(sat)+' Nothing was spent.');
    const [usd,b]=await Promise.all([satCoinUsd(coin),walletCore('wallet_defi_book',{coin,quote_coin:0,quote_sat:sat})]);
    if (!current()) return;
    const q=satEstimate(b,coin,amount,usd);
    if (changed() || !q || b.open!==true || !bondUnits(b.sat_held_atomic) || amount>BigInt(b.sat_held_atomic))
      return say('Cannot verify the sale amount or pool quote. Nothing was submitted.');
    const approved=await confirmCost({title:'Sell SAT for '+coin, confirmLabel:'Sell SAT',
      lines:[{label:'You sell',usd:q.grossUsd,estimate:true,detail:bondAmount(amount)+(whole ? (exact ? ' — one whole note, no USDm fee' :
        ' — from one note, the rest comes back to you, no USDm fee') : '')},
        {label:'Included pool fee',usd:q.feeUsd,estimate:true,detail:bondAmount(q.fee)+' if filled'},
        {label:'Estimated payout',usd:q.paidUsd,estimate:true,detail:'≈ '+q.payout+' at the last price, '+
          (to ? 'to '+to : 'in this wallet, under your own '+name+' key')}],
      warning:(whole ? '' : satPartWords(sat)+' ')+
        'Your sell fills at the next batch’s clearing price with no minimum. You may receive less than the estimate. '+
        'If the pool cannot pay the batch, your SAT is returned. Amounts below the smallest payout piece stay in your wallet as '+name+'.'+
        (to ? ' The custody set sees this address. Check the full address. A wrong payment cannot be taken back.' : '')});
    if (!current()) return;
    if (!approved) { rows.replaceChildren(); return; }
    if (changed() || whole!==satOneNote(sat) || exact!==_satWhole.notes.includes(String(amount)))
      return say('Sale terms changed. Review the order again. Nothing was submitted.');
    invoked=true;
    say('Submitting your sale…');
    const r=await walletCore('wallet_sell_sat',{coin,sat,payout_to:to,one_note:whole,pool_fee_atomic:q.fee});
    if (!current()) return;
    say(satSaleStatus(r,coin,amount,to,whole,q.fee) || 'Sale unconfirmed. Check your orders before trying again.');
    startSatPoll();
    satWholeNotes();
  } catch (e) {
    if (current()) say(invoked ? 'Sale unconfirmed. Check your orders before trying again. '+String(e?.message || e) :
      'Nothing was submitted. '+String(e?.message || e));
  } finally {
    if (satSale===ticket) { satSale=null; btn.disabled=false; }
  }
}
let _satPoll = null;
function stopSatPoll() { if (_satPoll) { clearTimeout(_satPoll); _satPoll = null; } }
// The trade progress: orders in flight, claims made, deposits waiting, payouts on their way — every 1 s while one is in flight, else 3 s.
function startSatPoll() {
  stopSatPoll();
  const tick = async () => {
    if (state.view !== 'buy' || state.buyMode !== 'sat') { stopSatPoll(); return; }
    let inFlight = false;
    try { const p = await walletCore('wallet_defi_progress'); renderSatOrders(p); inFlight = (p.orders || []).length > 0 || (p.intents || []).length > 0 || (p.payouts || []).length > 0; } catch (_) {}
    _satPoll = setTimeout(tick, inFlight ? 1000 : 3000);
  };
  tick();
}
function renderSatOrders(p) {
  const el = document.getElementById('satOrderRows'); if (!el) return;
  const row = (t) => { const d = document.createElement('div'); d.className = 'settings-row'; d.textContent = t; return d; };
  const num = (v) => Number(v).toLocaleString(undefined, { maximumFractionDigits: 8 });
  const orderWords = (o) => {
    const side = o.sell ? 'Sell ' + num(o.paid) + ' SAT for ' + o.coin : 'Buy SAT with ' + num(o.paid) + ' ' + o.coin;
    const got = num(o.got) + (o.pays_coin ? ' ' + o.coin : ' SAT');
    const state_ = o.status === 'open' ? 'waiting for its batch'
      : o.status === 'filled' ? 'filled, claiming ' + got
      : o.status === 'returned' ? 'the pool could not pay this batch\'s sells, your SAT is coming back'
      : o.status === 'above_max' ? 'the price went above your maximum, your ' + o.coin + ' is coming back'
      : o.status === 'refunded' ? 'the batch did not settle, your ' + o.coin + ' is coming back' : o.status;
    return side + ' · ' + state_;
  };
  const nodes = (p.claimed || []).map((c) => row(c.status === 'returned' ? 'Your ' + num(c.got_coin) + ' SAT came back: the pool could not pay that batch\'s sells. You can sell again.'
      : c.pays_coin && c.sell ? 'Sold for ' + num(c.got_coin) + ' ' + c.coin + ', paying it out now'
      : c.pays_coin ? 'Your ' + num(c.got_coin) + ' ' + c.coin + ' came back to this wallet'
      : 'Received ' + num(c.got_coin) + ' SAT'))
    .concat((p.orders || []).map((o) => row(orderWords(o))))
    .concat((p.payouts || []).map((x) => row('Paying ' + num(x.left) + ' ' + x.coin + ' to ' + String(x.to).slice(0, 12) + '… · ' + num(x.sent) + ' ' + x.coin + ' handed to custody')))
    .concat((p.intents || []).map((i) => row('A deposit of ' + num(i.amount_coin) + ' ' + i.coin + ' · ' + (i.earn ? 'it joins the ' + i.coin + ' pool once it mints' : 'the order goes out once it mints'))))
    // SAT-WAIT-WORDS: `preparing` counts every queued order — one whose exact note is being made AND one waiting for the pool to take orders
    .concat(p.preparing ? [row(p.preparing + ' order(s) waiting to go out (a note being made, or the pool not yet taking orders), then sent on their own')] : []);
  el.classList.toggle('hidden', nodes.length === 0);
  el.replaceChildren(...nodes);
  if ((p.claimed || []).length) renderBalance();
}
// ⭐ EARN: deposit SAT into a pool and earn every trade's fee; the positions this wallet holds (kept on this device only);
// withdraw one at the pool's next Earn batch. Every cost and every payout in dollars before the user acts.
function earnCoin() { return state.earnCoin || 'BTC'; }
// A SAT's dollar price: the pool's last price in the coin times the coin's dollar mark; null with no mark (the screen then speaks in SAT).
async function earnSatUsd(coin, coinPerSat) {
  const usd = await satCoinUsd(coin);
  return usd && coinPerSat > 0 ? { sat: coinPerSat * usd, coin: usd } : null;
}
function earnUsdWords(v, px) { return px ? ' <span style="opacity:.7">(' + usdText(v) + ')</span>' : ''; }
const EARN_COIN_NAME = { BTC: 'Bitcoin', XMR: 'Monero', ETH: 'Ether', SOL: 'SOL', ZEC: 'Zcash' };
// ⭐ E1c: which side the deposit brings — SAT, the pool's coin, or both at once (how a new pool gets its first price)
function earnSide() { return state.earnSide || 'sat'; }
// Ether and SOL are held on their own chains (the person's own key): a deposit of them goes in through the bridge in standard pieces
function earnFromHeld(coin) { return coin === 'ETH' || coin === 'SOL' || coin === 'ZEC'; }
// A-F320. A deposit uses one source. Re-read it before confirmation, then submit exactly that choice.
function earnInput(text, places) {
  const units = ledgerUnitsAt(text, places);
  if (units === null || units < 2n) throw new Error('Enter at least two whole base units, with no fractional base units.');
  return atomicDecimal(units, places);
}
async function earnFunding(coin, book, text) {
  const places = book.coin_decimals;
  if (book.coin !== coin || !bondUnits(book.coin_held_atomic) || !Number.isInteger(places) || places < 0 || places > 18)
    throw new Error('The pool balance is unavailable.');
  const notes = BigInt(book.coin_held_atomic);
  const decimal = Number(text) > 0 ? earnInput(text, places) : '0';
  const amount = Number(decimal);
  if (!earnFromHeld(coin) || (notes > 0n && notes >= (ledgerUnitsAt(decimal, places) || 0n))) {
    return { have:atomicDecimal(notes, places), fromHeld:false, native:null, amount:decimal, places };
  }
  const key = coin.toLowerCase();
  const holding = await walletCore('wallet_' + key + '_holding');
  const have = Number(holding['spendable_' + key]);
  if (!Number.isFinite(have)) throw new Error('The spendable ' + coin + ' balance is unavailable.');
  if (!(amount > 0)) return { have, fromHeld: true, native: null, amount };
  if (earnInput(String(amount), places) !== decimal) throw new Error('Cannot quote this amount exactly on the native chain.');
  const native = await walletCore('wallet_coin_earn_quote', { coin, amount });
  if (!native || native.coin !== coin
    || !matchesPieceQuote(native, amount, native.deposit, native.kept, native.fee, places) || !approvedPieceFee(native)) {
    throw new Error('The deposit quote does not match the requested amount. Nothing was submitted.');
  }
  return { have, fromHeld:true, native, amount:earnInput(String(native.deposit), places), places };
}
// SAT's dollar price from the market (the Bitcoin pool's last price times Bitcoin's dollar mark), so a NEW pool's two sides can be
// matched to dollar prices before it has a price of its own; null without a mark
async function earnSatUsdMarket() {
  try {
    const b = await walletCore('wallet_defi_book', { coin: 'BTC', quote_coin: 0, quote_sat: 0 });
    const usd = await satCoinUsd('BTC');
    const p = Number(b.price_coin_per_sat);
    return usd && p > 0 ? p * usd : null;
  } catch (_) { return null; }
}
function wireEarnForm(balance) {
  const f = document.getElementById('earnForm');
  if (!f || f._wired) { syncEarnForm(balance); return; }
  f._wired = true;
  document.querySelectorAll('#earnCoinSeg .seg-btn').forEach((b) => { b.onclick = () => { state.earnCoin = b.dataset.coin; syncEarnForm(); refreshEarn(); }; });
  document.querySelectorAll('#earnSideSeg .seg-btn').forEach((b) => { b.onclick = () => { state.earnSide = b.dataset.side; syncEarnForm(); }; });
  document.getElementById('earnAmount').addEventListener('input', earnRecompute);
  document.getElementById('earnCoinAmount').addEventListener('input', earnRecompute);
  document.getElementById('btnEarnGo').onclick = doEarnGo;
  syncEarnForm(balance);
}
function syncEarnForm(balance) {
  const coin = earnCoin();
  const side = earnSide();
  document.querySelectorAll('#earnCoinSeg .seg-btn').forEach((x) => x.classList.toggle('active', x.dataset.coin === coin));
  document.querySelectorAll('#earnSideSeg .seg-btn').forEach((x) => x.classList.toggle('active', x.dataset.side === side));
  document.getElementById('earnSideCoinLogo').src = 'assets/coins/' + coin + '.svg';
  document.getElementById('earnSideCoinName').textContent = EARN_COIN_NAME[coin] || coin;
  document.getElementById('earnCoinUnit').textContent = coin;
  document.getElementById('earnCoinLabel').textContent = side === 'both' ? 'And' : 'You deposit';
  document.getElementById('earnSatField').classList.toggle('hidden', side === 'coin');
  document.getElementById('earnCoinField').classList.toggle('hidden', side === 'sat');
  document.getElementById('btnEarnGo').textContent = side === 'sat' ? 'Deposit SAT into the ' + coin + ' pool'
    : side === 'coin' ? 'Deposit ' + (EARN_COIN_NAME[coin] || coin) + ' into the pool' : 'Deposit both sides';
  wholeNotes('earn', balance);
  earnRecompute();
  renderLpHero();
}
// ⭐ EARN HERO (user 2026-12-10: "Users should be able to deposit liquidity straight from the earn page in the wallet ... the adding
// liquidity front end should look high quality like the rest of the wallet with moving designs"): the chosen pool's emblem, its last
// clearing price (public chain state, the separation clause's one price per batch) and THIS wallet's own share and fees in it, from its
// own positions. Never a pool's depth, volume or anyone else's position: the chain does not publish them.
let _lpHeroSeq = 0;
const _lpBook = {}; // coin -> [read at ms, book]: one book read a pool every 10 s, however often the page redraws
async function lpBookOf(coin) {
  const had = _lpBook[coin];
  if (had && Date.now() - had[0] < 10000) return had[1];
  const b = await walletCore('wallet_defi_book', { coin, quote_coin: 0, quote_sat: 0 });
  _lpBook[coin] = [Date.now(), b];
  return b;
}
async function renderLpHero(positions) {
  const coin = earnCoin();
  const seq = ++_lpHeroSeq;
  if (positions) state.earnPositions = positions;
  const hero = document.getElementById('lpHero');
  const logo = document.getElementById('lpHeroCoin');
  if (logo && logo.getAttribute('src') !== 'assets/coins/' + coin + '.svg') {
    logo.setAttribute('src', 'assets/coins/' + coin + '.svg');
    if (hero) { hero.classList.remove('lp-swap'); void hero.offsetWidth; hero.classList.add('lp-swap'); } // the new pool's coin arrives
  }
  const set = (id, t) => { const el = document.getElementById(id); if (el && el.textContent !== t) el.textContent = t; };
  set('lpHeroPair', 'SAT / ' + (EARN_COIN_NAME[coin] || coin) + ' pool');
  let b = null, px = null;
  try { b = await lpBookOf(coin); px = await earnSatUsd(coin, Number(b.price_coin_per_sat)); } catch (_) {}
  if (seq !== _lpHeroSeq) return; // a newer pool was chosen while this one was read
  const p = b ? Number(b.price_coin_per_sat) : 0;
  set('lpHeroPrice', p > 0 ? (px ? usdText(px.sat) + ' a SAT' : coinText(p, coin) + ' a SAT') : (b ? 'No trades yet' : '—'));
  const mine = (state.earnPositions || []).filter((q) => q.coin === coin && (q.status === 'open' || q.status === 'withdrawing'));
  if (!mine.length) { set('lpHeroMine', 'None yet'); set('lpHeroFees', '—'); return; }
  const a = earnAmounts(mine, px);
  set('lpHeroMine', a.share + earnDollars(a.shareUsd));
  set('lpHeroFees', a.fees + earnDollars(a.feeUsd));
}

// The card, pool total and withdrawal approval use the same atomic amounts.
// Only dollar estimates pass through floating point. An unavailable reading
// on one position makes that total unknown, never a smaller confirmed sum.
function earnAmounts(ps, px) {
  const {coin, coin_decimals: places} = ps[0];
  const sum = key => ps.every(p => bondUnits(p[key])) ? ps.reduce((n,p) => n + BigInt(p[key]), 0n) : null;
  const sat = sum('withdraw_sat_atomic'), native = sum('withdraw_coin_atomic'), income = sum('income_sat_atomic');
  const shareKnown = sat !== null && native !== null && Number.isInteger(places) && places >= 0 && places <= 18 &&
    ps.every(p => p.coin === coin && p.coin_decimals === places);
  return {
    share: shareKnown ? bondAmount(sat) + ' + ' + atomicDecimal(native, places) + ' ' + coin : 'Unavailable',
    fees: income === null ? 'Unavailable' : bondAmount(income),
    shareUsd: px && shareKnown ? Number(sat) / 1e8 * px.sat + Number(native) / 10 ** places * px.coin : null,
    feeUsd: px && income !== null ? Number(income) / 1e8 * px.sat : null,
    available: shareKnown && income !== null
  };
}
function usdEstimateText(amount) {
  return amount > 0 && amount < 0.001 ? '<$0.001' : usdText(amount);
}
function earnDollars(amount) {
  return Number.isFinite(amount) ? ' (' + usdEstimateText(amount) + ')' : '';
}
function earnPositionWords(q, coin, px, side, amount, places) {
  const sat = side === 'sat';
  const value = ledgerUnitsAt(amount, sat ? 8 : places);
  if (q?.coin !== coin || q.side !== side || q.coin_decimals !== places ||
      !Number.isInteger(places) || places < 0 || places > 18 || !value ||
      ![q.deposit_atomic,q.sold_atomic,q.acquired_atomic,q.withdraw_sat_atomic,q.withdraw_coin_atomic,q.refund_sat_atomic].every(bondUnits) ||
      BigInt(q.deposit_atomic) !== value || BigInt(q.sold_atomic) !== value / 2n ||
      BigInt(q.refund_sat_atomic) > (sat ? value - value / 2n : 0n)) {
    throw new Error('The pool quote does not match the deposit. Nothing was submitted.');
  }
  const label = units => atomicDecimal(units, places) + ' ' + coin;
  const sold = sat ? bondAmount(q.sold_atomic) : label(q.sold_atomic);
  const acquired = sat ? label(q.acquired_atomic) : bondAmount(q.acquired_atomic);
  const refund = q.refund_sat_atomic === '0' ? '' : ' · ' + bondAmount(q.refund_sat_atomic) + ' returned at deposit settlement (estimate)';
  const share = earnAmounts([q], px);
  const cost = px ? Math.max(0, sat
    ? Number(value - BigInt(q.refund_sat_atomic) - BigInt(q.withdraw_sat_atomic)) / 1e8 * px.sat - Number(q.withdraw_coin_atomic) / 10 ** places * px.coin
    : Number(value - BigInt(q.withdraw_coin_atomic)) / 10 ** places * px.coin - Number(q.withdraw_sat_atomic) / 1e8 * px.sat) : null;
  return { worth:share.shareUsd, share:share.share, sold, acquired, refund, cost,
    html:'<b>' + escapeHtml(share.share) + '</b>' + earnUsdWords(share.shareUsd, px) };
}
let earnPreview = 0;
async function earnRecompute() {
  const request = ++earnPreview;
  const el = document.getElementById('earnReceive'); if (!el) return;
  const held = document.getElementById('earnHeld');
  const coin = earnCoin();
  const side = earnSide();
  // A previous pool's amount cannot stand in for a fresh balance read.
  held.textContent = '';
  const satTextInput = document.getElementById('earnAmount').value;
  const amt = document.getElementById('earnCoinAmount').value;
  if (side !== 'coin') markWhole('earn');
  try {
    const sat = side !== 'coin' && Number(satTextInput) > 0 ? earnInput(satTextInput, 8) : '0';
    const b = await walletCore('wallet_defi_book', { coin, quote_coin: 0, quote_sat: 0 });
    const funding = side === 'sat' ? null : await earnFunding(coin, b, amt);
    if (request !== earnPreview) return;
    const have = funding && funding.have;
    held.classList.toggle('hidden', have == null);
    if (have != null) {
      const satHeld = b.sat_held_atomic === '0' || validPaymentAmount(b.sat_held_atomic)
        ? ' and ' + potDecimal(b.sat_held_atomic) + ' SAT' : '. SAT balance unavailable';
      held.textContent = 'You hold ' + (funding.fromHeld ? coinText(have, coin) : have + ' ' + coin) +
        (funding.fromHeld ? ' on ' + (EARN_COIN_NAME[coin] || coin) + '\'s own chain' : ' on this chain') +
        (side === 'both' ? satHeld : '') + '.';
    }
    if (side === 'sat') {
      if (!(sat > 0)) { el.textContent = 'Enter how much SAT to deposit to see what it earns.'; return; }
      const q = await walletCore('wallet_earn_quote', { coin, sat });
      const px = await earnSatUsd(coin, Number(q.price_coin_per_sat));
      if (request !== earnPreview) return;
      const w = earnPositionWords(q, coin, px, 'sat', sat, b.coin_decimals);
      const cost = w.cost;
      const part = _satWhole.notes.length ? satPartWords(sat, 'deposit') : '';
      el.innerHTML = 'Your position would be worth ' + w.html + ' at the last price' + escapeHtml(w.refund) + (px ? ', after a one-time cost of ' + escapeHtml(usdCostText(cost)) + ' (the fee on the half that is sold)' : '') + '. It then earns its share of every trade\'s fee.' +
        (part ? '<div class="card-note' + (_satWhole.usdm > 0 ? '' : ' warn') + '">' + escapeHtml(part) + '</div>' : '');
      return;
    }
    if (side === 'coin') {
      if (!(amt > 0)) { el.textContent = 'Enter how much ' + coin + ' to deposit to see what it earns.'; return; }
      const q = await walletCore('wallet_earn_quote_coin', { coin, amount: funding.amount });
      const px = await earnSatUsd(coin, Number(q.price_coin_per_sat));
      if (request !== earnPreview) return;
      const w = earnPositionWords(q, coin, px, 'coin', funding.amount, b.coin_decimals);
      const cost = w.cost;
      let fees = '';
      if (funding.native) {
        const n = funding.native;
        fees = ' It goes in as ' + n.pieces_n + ' standard piece' + (n.pieces_n === 1 ? '' : 's') + ' (' + escapeHtml((String(n.kept) + ' ' + coin)) + ' stays held), ' + escapeHtml(coin) + ' network fees ' + (n.fee_usd != null ? escapeHtml(usdCostText(n.fee_usd)) : escapeHtml((String(n.fee) + ' ' + coin))) + '.';
      }
      el.innerHTML = 'Your position would be worth ' + w.html + ' at the last price' + escapeHtml(w.refund) + (px ? ', after a one-time cost of ' + escapeHtml(usdCostText(cost)) + ' (the fee on the half that buys SAT)' : '') + '.' + fees;
      return;
    }
    // both sides: each deposit's own position, and the ratio checked against dollar prices
    if (!(sat > 0) || !(amt > 0)) { el.textContent = 'Enter both amounts. In a new pool their ratio is its first price, so match them to dollar prices.'; return; }
    const satUsd = await earnSatUsdMarket();
    const coinUsd = await satCoinUsd(coin);
    if (request !== earnPreview) return;
    let ratio = '';
    if (satUsd && coinUsd) {
      const match = sat * satUsd / coinUsd;
      const off = Math.abs(funding.amount - match) / match;
      ratio = ' At dollar prices, ' + escapeHtml(sat + ' SAT') + ' matches ' + escapeHtml(coinText(match, coin)) + (off > 0.02
        ? ' — <b>your amounts are ' + Math.round(off * 100) + '% apart from that</b>, so in a new pool they would set an off-market price that traders correct at the providers\' cost.'
        : ', and your amounts match it.');
    }
    el.innerHTML = 'You deposit ' + escapeHtml(sat + ' SAT') + earnUsdWords(sat * satUsd, satUsd) + ' and ' + escapeHtml(funding.amount + ' ' + coin) + earnUsdWords(funding.amount * coinUsd, coinUsd) + ' in two separate orders. Each side can settle independently.' + ratio;
  } catch (e) { if (request === earnPreview) { held.textContent = ''; el.textContent = String(e && e.message || e); } }
}
// One confirmation for one side's deposit; returns true when the user approved it
async function earnConfirmSat(coin, sat, b, both) {
  const q = await walletCore('wallet_earn_quote', { coin, sat });
  const px = await earnSatUsd(coin, Number(q.price_coin_per_sat));
  const w = earnPositionWords(q, coin, px, 'sat', sat, b.coin_decimals);
  return confirmCost({ title: (both ? 'First, deposit SAT into the ' : 'Deposit SAT into the ') + coin + ' pool', confirmLabel: 'Deposit SAT',
    lines: [{ label: 'You deposit', estimate:true, usd: px ? sat * px.sat : null, detail: sat + ' SAT from this wallet' },
      { label: 'Half is sold', usd: px ? Number(q.sold_atomic) / 1e8 * px.sat : null, detail: w.sold + ' for ≈ ' + w.acquired + ' in the pool\'s next deposit batch (one each hour), at its one price' },
      { label: 'Your position', estimate:true, usd: w.worth, detail: '≈ ' + w.share + ' if withdrawn at the last price' + w.refund },
      { label: 'One-time cost', cost: true, usd: w.cost, detail: 'the fee on the sold half, and rounding that stays in the pool' }],
    warning: 'Your position holds SAT and ' + coin + ' in the pool\'s ratio, so what it is worth moves with the SAT price (like any pool, a large price move can leave it worth less than holding SAT alone). ' +
      'It joins the pool at the hour\'s deposit batch and earns from the next hour on. If that batch\'s sells do not settle, your SAT comes back whole. Withdraw any time: it pays at the pool\'s next Earn batch (one in every ' + (b.earn_every || 8) + '), your share plus the fees it earned. ' +
      'Nothing on the chain names you, your deposit or its size.' });
}
async function earnConfirmCoin(coin, funding, b, both) {
  const { amount: amt, native: n } = funding;
  const q = await walletCore('wallet_earn_quote_coin', { coin, amount: amt });
  const px = await earnSatUsd(coin, Number(q.price_coin_per_sat));
  const usdc = px ? px.coin : await satCoinUsd(coin);
  const w = earnPositionWords(q, coin, px, 'coin', amt, b.coin_decimals);
  const lines = [{ label: 'You deposit', estimate:true, usd: n?.deposit_usd ?? (usdc ? amt * usdc : null), detail: amt + ' ' + coin + (n ? ' from your own ' + (EARN_COIN_NAME[coin] || coin) : ' from this wallet') },
    { label: 'Half buys SAT', usd: usdc ? Number(q.sold_atomic) / 10 ** b.coin_decimals * usdc : null, detail: w.sold + ' for ≈ ' + w.acquired + ' in the pool\'s next deposit batch, at its one price' },
    { label: 'Your position', estimate:true, usd: w.worth, detail: '≈ ' + w.share + ' if withdrawn at the last price' + w.refund },
    { label: 'One-time cost', cost: true, usd: w.cost, detail: 'the fee on the half that buys SAT, and rounding that stays in the pool' }];
  if (n) {
    lines.push({ label: coin + ' network fees', cost: true, usd: n.fee_usd ?? (usdc ? n.fee * usdc : null), detail: (n.piece_fee_is_max ? 'at most ' : '') + (String(n.fee) + ' ' + coin) + ' for ' + n.pieces_n + ' transfer' + (n.pieces_n === 1 ? '' : 's') + ' from your own key. ' + (String(n.kept) + ' ' + coin) + ' below the smallest piece stays held.' });
  }
  return confirmCost({ title: (both ? 'Then, deposit ' : 'Deposit ') + (EARN_COIN_NAME[coin] || coin) + ' into the ' + coin + ' pool', confirmLabel: 'Deposit ' + coin, lines,
    warning: 'Your position holds SAT and ' + coin + ' in the pool\'s ratio, so what it is worth moves with their prices (like any pool, a large price move can leave it worth less than holding ' + coin + ' alone). ' +
      'It joins the pool at the hour\'s deposit batch. If that batch does not settle, or a new pool gets no SAT in the same hour, your ' + coin + ' comes back whole to this wallet. ' +
      (n ? 'Each piece goes from your own key to a separate deposit address. ' : '') +
      'Withdraw any time, at the pool\'s next Earn batch (one in every ' + (b.earn_every || 8) + '). Nothing on the chain names you, your deposit or its size.' });
}
// Distinguish a saved request from a custody acknowledgement. Neither
// establishes that a pool batch has opened the position.
function earnDepositReceipt(r, coin, side, amount, places, seen) {
  const uncertain = () => { throw new Error('Deposit status uncertain.'); };
  const id = r?.earn_id;
  const expected = ledgerUnitsAt(amount, places);
  if (typeof id !== 'string' || !/^earn-[a-f0-9]{32}$/.test(id) || seen.has(id) || !expected ||
      r.coin !== coin || r.side !== side || r.amount_atomic !== String(expected) ||
      Object.hasOwn(r,'error') || (Object.hasOwn(r,'ok') && r.ok !== true)) return uncertain();
  seen.add(id);
  const asset = side === 'sat' ? 'SAT' : coin;
  const total = amount + ' ' + asset;
  if (r.placed === true && !Object.hasOwn(r,'waiting') && !Object.hasOwn(r,'preparing'))
    return asset + ' deposit sent for this hour’s deposit batch. ' + total + ' · confirmation pending.';
  if (r.placed !== false || r.preparing !== true) return uncertain();
  if (!Object.hasOwn(r,'waiting')) return 'Making a note of exactly this much ' + asset + ' (' + total + '). The deposit follows automatically.';
  if (r.waiting === 'deposit_batch') return asset + ' deposit queued for the pool’s next deposit batch. ' + total + ' awaiting submission.';
  if (r.waiting === 'moment') return asset + ' deposit waits a moment for the pool to take orders. ' + total + ' awaiting submission.'; // SAT-WAIT-WORDS
  return uncertain();
}
async function doEarnGo() {
  const rows = document.getElementById('earnRows');
  const submit = document.getElementById('btnEarnGo');
  if (submit.disabled) return;
  const coin = earnCoin();
  const side = earnSide();
  const satInput = document.getElementById('earnAmount').value;
  const amt = document.getElementById('earnCoinAmount').value;
  const revision = _paymentRevision, network = state.net;
  const here = () => revision === _paymentRevision && network === state.net && state.view === 'earn';
  const current = () => here() &&
    side === earnSide() && coin === earnCoin() && satInput === document.getElementById('earnAmount').value &&
    amt === document.getElementById('earnCoinAmount').value;
  const say = (m) => { if (here()) rows.innerHTML = '<div class="settings-empty">' + m + '</div>'; };
  if (side !== 'coin' && !(Number(satInput) > 0)) { say('Enter an amount of SAT above 0.'); return; }
  if (side !== 'sat' && !(Number(amt) > 0)) { say('Enter an amount of ' + escapeHtml(coin) + ' above 0.'); return; }
  const msgs = [];
  submit.disabled = true;
  let submitting = false;
  try {
    const sat = side === 'coin' ? '0' : earnInput(satInput, 8);
    const b = await walletCore('wallet_defi_book', { coin, quote_coin: 0, quote_sat: 0 });
    if (!current()) return;
    if (!b.open) { say('The ' + escapeHtml(coin) + ' pool is not open on this chain yet.'); return; }
    if (side !== 'coin' && !bondUnits(b.sat_held_atomic)) throw new Error('The SAT balance is unavailable.');
    if (side !== 'coin' && BigInt(b.sat_held_atomic) < validatorSatUnits(sat)) { say('This wallet holds ' + bondAmount(b.sat_held_atomic) + '. Buy SAT first (Trade SAT), then deposit it here.'); return; }
    // SAT-ONLY-HOLDER (A-F306): a partial amount with no USDm to make its exact note is refused here, in words, before anything is spent
    if (side !== 'coin') {
      await wholeNotes('earn');
      if (!satOneNote(sat) && !(_satWhole.usdm > 0)) { say(escapeHtml(satPartWords(sat, 'deposit') + ' Nothing was spent.')); return; }
    }
    let funding;
    if (side !== 'sat') {
      funding = await earnFunding(coin, b, amt);
      const needed = Number(funding.amount) + (funding.native?.fee ?? 0);
      const enough = funding.fromHeld ? funding.have >= needed : BigInt(b.coin_held_atomic) >= ledgerUnitsAt(funding.amount, funding.places);
      if (!enough) { say('This wallet holds ' + escapeHtml(funding.have + ' ' + coin) + (funding.fromHeld ? '. The deposit and network fees require ' + escapeHtml(coinText(needed, coin)) + '.' : ' on this chain.')); return; }
    }
    if (side !== 'coin') {
      if (!current() || !(await earnConfirmSat(coin, sat, b, side === 'both'))) return;
    }
    if (side !== 'sat') {
      if (!current() || !(await earnConfirmCoin(coin, funding, b, side === 'both'))) return;
    }
    if (!current()) return;
    submitting = true;
    const receipts = new Set();
    pendingEarnExit = null;
    say('Submitting deposit…');
    if (side !== 'coin') {
      const r = await walletCore('wallet_earn_deposit', { coin, sat });
      msgs.push(escapeHtml(earnDepositReceipt(r, coin, 'sat', sat, 8, receipts)));
    }
    if (side !== 'sat') {
      if (!current()) {
        if (msgs.length) say(msgs.join(' ') + ' The coin deposit was not submitted because the form changed.');
        return;
      }
      if (funding.fromHeld) {
        if (msgs.length) say(msgs.join(' ') + ' Sending ' + escapeHtml(coin) + ' separately…');
        const quote = funding.native;
        const r = await walletCore('wallet_coin_earn', { coin, amount: Number(amt), piece_fee_atomic: quote.piece_fee_atomic });
        if (!publishedPieces(r, quote) || r.coin !== coin || r.kept !== quote.kept) {
          throw new Error('The wallet could not confirm every transfer receipt. Some transfers may already have been submitted.');
        }
        msgs.push(escapeHtml(coin) + ' submitted from your own key in ' + r.pieces.length + ' standard piece' + (r.pieces.length === 1 ? '' : 's') + '. Awaiting network confirmation and the pool deposit batch.');
      } else {
        const r = await walletCore('wallet_earn_deposit_coin', { coin, amount: funding.amount });
        msgs.push(escapeHtml(earnDepositReceipt(r, coin, 'coin', funding.amount, funding.places, receipts)));
      }
    }
    say(msgs.join(' ') + ' A position appears below if the pool accepts the deposit.');
  } catch (e) {
    const why = escapeHtml(String(e && e.message || e));
    say(msgs.join(' ') + (submitting ? ' Check your recent activity before trying again. Do not repeat a submitted deposit. ' : '') + why);
  } finally { submit.disabled = false; }
  startEarnPoll();
}
let earnExitReview = null, pendingEarnExit = null;
function identifiedPosition(p) {
  return typeof p?.position_ref === 'string' && /^[a-f0-9]{64}$/.test(p.position_ref) &&
    !/^0+$/.test(p.position_ref) && bondUnits(p.units_atomic) && p.units_atomic !== '0';
}
function earnExitText(p, balance) {
  const r = balance?.final_earn_exit;
  if (!identifiedPosition(p) || balance?.balance_verified !== true || balance.verdict !== 'verified' ||
      r?.position_ref !== p.position_ref || r.units_atomic !== p.units_atomic || r.coin !== p.coin ||
      r.coin_decimals !== p.coin_decimals || !Number.isInteger(r.coin_decimals) || r.coin_decimals < 0 || r.coin_decimals > 18 ||
      ![r.share_sat_atomic,r.income_sat_atomic,r.coin_atomic,balance.spendable_sat_atomic].every(bondUnits)) return null;
  const total = BigInt(r.share_sat_atomic) + BigInt(r.income_sat_atomic);
  if (!total || r.coin_atomic === '0' || BigInt(balance.spendable_sat_atomic) < total) return null;
  return 'Withdrawal final · ' + bondAmount(total) + ' including ' + bondAmount(r.income_sat_atomic) +
    ' in earnings, plus ' + atomicDecimal(r.coin_atomic,r.coin_decimals) + ' ' + r.coin + ' in this wallet.';
}
async function doEarnWithdraw(p) {
  if (earnExitReview || !identifiedPosition(p)) return;
  const review = earnExitReview = {};
  const rows = document.getElementById('earnRows');
  const revision = _paymentRevision, network = state.net;
  const current = () => review === earnExitReview && revision === _paymentRevision && network === state.net && state.view === 'earn';
  try {
    const b = await walletCore('wallet_defi_book', { coin: p.coin, quote_coin: 0, quote_sat: 0 });
    const px = await earnSatUsd(p.coin, Number(b.price_coin_per_sat));
    const a = earnAmounts([p], px);
    if (!current() || !a.available) return;
    if (!(await confirmCost({ title: 'Withdraw this position', confirmLabel: 'Withdraw',
      lines: [{ label: 'Your share', usd: a.shareUsd, estimate:true, detail: '≈ ' + a.share + ' at the last price' },
        { label: 'Fees it earned', usd: a.feeUsd, estimate:true, detail: a.fees + ', paid with the SAT' },
        { label: 'Withdrawal fee', usd: 0, detail: 'none' }],
      warning: 'It pays at the pool\'s next Earn batch (one in every ' + (b.earn_every || 8) + ' batches), at that batch\'s price. If that batch cannot pay every withdrawal, your position stays whole and is withdrawn at the next one, on its own.' }))) return;
    if (!current()) return;
    pendingEarnExit = null;
    rows.textContent = 'Requesting withdrawal…';
    const r = await walletCore('wallet_earn_withdraw', { index: p.index, positionRef:p.position_ref });
    if (!current()) return;
    if (r?.position_ref !== p.position_ref || r.coin !== p.coin || r.units_atomic !== p.units_atomic ||
        Object.hasOwn(r,'error') || (Object.hasOwn(r,'ok') && r.ok !== true) ||
        !((r.placed === true && r.waiting == null) || (r.placed === false && typeof r.waiting === 'string' && r.waiting.trim()))) {
      throw new Error('Withdrawal status uncertain. Check the position before trying again.');
    }
    pendingEarnExit = p;
    const wmsg = r.placed ? 'Withdrawal sent · confirmation pending for SAT and ' + escapeHtml(p.coin) + '.'
      : String(r.waiting || '').includes('income posts') ? 'Withdrawal queued: this hour\'s income is being paid out first, so your withdrawal includes it. It goes out on its own at the next Earn batch.'
      : 'Withdrawal queued: it goes out on its own when the pool\'s next Earn batch opens.';
    rows.innerHTML = '<div class="settings-empty">' + wmsg + '</div>';
  } catch (e) {
    if (!current()) return;
    rows.innerHTML = '<div class="settings-empty">' + escapeHtml(String(e && e.message || e)) + '</div>';
  } finally {
    if (earnExitReview === review) earnExitReview = null;
  }
  refreshEarn();
}
let _earnPoll = null, _earnRead = 0, _earnLoop = 0;
function stopEarnPoll() {
  _earnLoop++;
  if (_earnPoll) { clearTimeout(_earnPoll); _earnPoll = null; }
}
// The progress poll moves deposits and withdrawals on (placing a waiting withdrawal when its Earn batch opens, collecting the claims), then lists the positions.
async function refreshEarn() {
  const read = ++_earnRead;
  let inFlight = false;
  try {
    const pr = await walletCore('wallet_defi_progress');
    if (read !== _earnRead) return false;
    inFlight = (pr.orders || []).some((o) => o.kind === 'deposit' || o.kind === 'withdraw');
    renderEarnFlight(pr);
  } catch (_) {}
  if (read !== _earnRead) return false;
  try {
    const positions = await walletCore('wallet_earn_positions');
    if (read === _earnRead) await renderEarnPositions(positions);
  } catch (_) {
    if (read === _earnRead) {
      _lpHeroSeq++;
      state.earnPositions = [];
      for (const id of ['lpHeroMine','lpHeroFees','earnPositionRows']) document.getElementById(id).textContent = 'Unavailable';
    }
  }
  const exit = pendingEarnExit;
  // Other deposits can stay open for an entire batch. Only this exit's
  // own two credits can decide its displayed result.
  if (exit && read === _earnRead) {
    const balance = await walletCore('wallet_balance',{earnExitRef:exit.position_ref}).catch(()=>null);
    const message = earnExitText(exit,balance);
    if (message && exit === pendingEarnExit && read === _earnRead) {
      document.getElementById('earnRows').textContent = message;
      pendingEarnExit = null;
    }
  }
  return inFlight;
}
function startEarnPoll() {
  stopEarnPoll();
  const loop = _earnLoop;
  const tick = async () => {
    if (state.view !== 'earn') { stopEarnPoll(); return; } // E1: the pools' liquidity lives on the Earn page
    const inFlight = await refreshEarn();
    if (loop === _earnLoop) _earnPoll = setTimeout(tick, inFlight ? 1000 : 3000);
  };
  tick();
}
function renderEarnFlight(pr) {
  const el = document.getElementById('earnFlight'); if (!el) return;
  const lines = (pr.orders || []).filter((o) => o.kind === 'deposit' || o.kind === 'withdraw').map((o) => {
    const d = document.createElement('div'); d.className = 'settings-row';
    d.textContent = o.kind === 'deposit'
      ? 'Depositing ' + (o.sell ? satText(o.paid) : coinText(o.paid, o.coin)) + ' into the ' + o.coin + ' pool · ' + (o.status === 'open' ? 'waiting for its batch' : o.status === 'returned' ? 'the batch did not take deposits, your ' + (o.sell ? 'SAT' : o.coin) + ' is coming back' : o.status)
      : 'Withdrawing a position from the ' + o.coin + ' pool · ' + (o.status === 'open' ? 'waiting for its Earn batch' : o.status === 'withdrawn' ? 'paid, collecting your SAT and ' + o.coin : o.status);
    return d;
  });
  el.replaceChildren(...lines);
}
async function renderEarnPositions(r) {
  const el = document.getElementById('earnPositionRows'); if (!el) return;
  if (!Array.isArray(r?.positions)) throw new Error('Positions unavailable');
  const ps = r.positions, read = _earnRead;
  renderLpHero(ps);
  if (!ps.length) { el.innerHTML = '<div class="settings-empty">No positions yet. A deposit becomes one once its batch clears.</div>'; return; }
  const prices = {};
  for (const c of [...new Set(ps.map((p) => p.coin))]) {
    try { const b = await walletCore('wallet_defi_book', { coin: c, quote_coin: 0, quote_sat: 0 }); prices[c] = await earnSatUsd(c, Number(b.price_coin_per_sat)); } catch (_) { prices[c] = null; }
    if (read !== _earnRead) return;
  }
  el.replaceChildren(...ps.map((p) => {
    const a = earnAmounts([p], prices[p.coin]);
    const d = document.createElement('div'); d.className = 'settings-row';
    const words = document.createElement('div');
    const deposit = bondUnits(p.deposited_sat_atomic) ? bondAmount(p.deposited_sat_atomic)
      : a.available && bondUnits(p.deposited_coin_atomic) ? atomicDecimal(p.deposited_coin_atomic, p.coin_decimals) + ' ' + p.coin : '';
    if (p.status === 'open' && typeof p.earn_id === 'string' && /^earn-[a-f0-9]{32}$/.test(p.earn_id))
      d.dataset.earnId = p.earn_id;
    words.innerHTML = '<b>' + escapeHtml(p.coin) + ' pool</b> · ' + escapeHtml(a.share + earnDollars(a.shareUsd)) +
      '<div class="muted">Fees earned: ' + escapeHtml(a.fees + earnDollars(a.feeUsd)) +
      (deposit ? ' · deposited ' + escapeHtml(deposit) : '') + '</div>';
    d.appendChild(words);
    if (p.status === 'open' && a.available && identifiedPosition(p) && Number.isSafeInteger(p.index) && p.index >= 0) {
      const btn = document.createElement('button'); btn.className = 'chip'; btn.textContent = 'Withdraw';
      btn.onclick = () => doEarnWithdraw(p);
      d.appendChild(btn);
    } else {
      const s = document.createElement('div'); s.className = 'muted';
      s.textContent = p.status === 'open' ? 'Refreshing withdrawal details…' : p.status === 'withdrawing' ? 'Withdrawing at the next Earn batch' : p.status;
      d.appendChild(s);
    }
    return d;
  }));
}
// ⭐ §18.15 THE LIVE CHART: the price the chain publishes every batch, as a line with a crosshair; never volume or depth, which the chain does not hold.
let _satChartTimer = null;
function stopSatChart() { if (_satChartTimer) { clearTimeout(_satChartTimer); _satChartTimer = null; } }
function startSatChart() {
  stopSatChart();
  state.satRange = state.satRange == null ? 86400 : state.satRange;
  state.satChartUnit = state.satChartUnit || 'USD';
  document.querySelectorAll('#satRangeSeg .sat-range').forEach((b) => {
    b.classList.toggle('active', Number(b.dataset.range) === state.satRange);
    b.onclick = () => { state.satRange = Number(b.dataset.range); startSatChart(); };
  });
  document.querySelectorAll('#satUnitSeg .seg-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.unit === state.satChartUnit);
    b.onclick = () => { state.satChartUnit = b.dataset.unit; startSatChart(); };
  });
  const tick = async () => {
    if (state.view !== 'buy' || state.buyMode !== 'sat') { stopSatChart(); return; }
    try { await drawSatChart(); } catch (_) {}
    _satChartTimer = setTimeout(tick, 5000);
  };
  tick();
}
function satPriceText(v, unit, coin) {
  if (unit === 'USD') return usdText(v);
  return Number(v).toLocaleString(undefined, { maximumSignificantDigits: 6 }) + ' ' + coin;
}
async function drawSatChart() {
  const coin = satCoin();
  const [r, usd] = await Promise.all([walletCore('wallet_defi_prices', { coin, range_secs: state.satRange }), satCoinUsd(coin)]);
  if (coin !== satCoin()) return;
  const unit = state.satChartUnit === 'USD' && usd ? 'USD' : 'COIN';
  const scale = unit === 'USD' ? usd : 1;
  const raw = (r.points || []).map((p) => [Number(p[0]), Number(p[1]) * scale]);
  if (!raw.length) return;
  const pts = raw.length === 1 ? [[raw[0][0] - 60, raw[0][1]], raw[0]] : raw;
  const last = pts[pts.length - 1][1];
  const first = pts[0][1];
  const change = first > 0 ? (last - first) / first * 100 : 0;
  document.getElementById('satChartPrice').textContent = satPriceText(last, unit, coin) + ' per SAT';
  const rangeName = (document.querySelector('#satRangeSeg .sat-range.active') || {}).textContent || '';
  document.getElementById('satChartSub').textContent = (raw.length < 2 ? 'Launch price, no trades in this range yet' : (change >= 0 ? '▲ ' : '▼ ') + Math.abs(change).toFixed(2) + '% · ' + rangeName) + (unit === 'USD' ? ' · dollars at today\'s ' + coin + ' price' : '');
  const plot = document.getElementById('satChartPlot');
  const W = Math.max(280, plot.clientWidth || 480), H = 180, L = 4, R = 64, T = 10, B = 22;
  let lo = Math.min(...pts.map((p) => p[1])), hi = Math.max(...pts.map((p) => p[1]));
  if (hi - lo < hi * 0.002) { lo = hi * 0.95; hi = hi * 1.05; } else { const pad = (hi - lo) * 0.08; lo -= pad; hi += pad; }
  const t0 = pts[0][0], t1 = Math.max(pts[pts.length - 1][0], t0 + 1);
  const x = (t) => L + (t - t0) / (t1 - t0) * (W - L - R);
  const y = (v) => T + (1 - (v - lo) / (hi - lo)) * (H - T - B);
  const line = pts.map((p, i) => (i ? 'L' : 'M') + x(p[0]).toFixed(1) + ' ' + y(p[1]).toFixed(1)).join(' ');
  const area = line + ' L' + x(t1).toFixed(1) + ' ' + (H - B) + ' L' + x(t0).toFixed(1) + ' ' + (H - B) + ' Z';
  const short = (v) => unit === 'USD' ? usdText(v) : Number(v).toLocaleString(undefined, { maximumSignificantDigits: 4 });
  const when = (t) => { const d = new Date(t * 1000); return (t1 - t0) > 172800 ? d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); };
  const grid = [0, 0.5, 1].map((f) => { const v = lo + (hi - lo) * f; const gy = y(v).toFixed(1); return '<line class="sat-grid" x1="' + L + '" x2="' + (W - R) + '" y1="' + gy + '" y2="' + gy + '"/><text class="sat-axis" x="' + (W - R + 6) + '" y="' + (Number(gy) + 4) + '"></text>'; }).join('');
  plot.innerHTML = '<svg viewBox="0 0 ' + W + ' ' + H + '" width="100%" height="' + H + '" preserveAspectRatio="none">' + grid +
    '<path class="sat-area" d="' + area + '"/><path class="sat-line" d="' + line + '"/>' +
    '<line class="sat-cross hidden" y1="' + T + '" y2="' + (H - B) + '"/><circle class="sat-dot" r="4" cx="' + x(pts[pts.length - 1][0]).toFixed(1) + '" cy="' + y(last).toFixed(1) + '"/>' +
    '<text class="sat-axis" x="' + L + '" y="' + (H - 6) + '"></text><text class="sat-axis" text-anchor="end" x="' + (W - R) + '" y="' + (H - 6) + '"></text></svg><div class="sat-tip hidden"></div>';
  const texts = plot.querySelectorAll('text');
  [0, 0.5, 1].forEach((f, i) => { texts[i].textContent = short(lo + (hi - lo) * f); });
  texts[3].textContent = when(t0); texts[4].textContent = when(t1);
  const cross = plot.querySelector('.sat-cross'), dot = plot.querySelector('.sat-dot'), tip = plot.querySelector('.sat-tip');
  const reset = () => { cross.classList.add('hidden'); tip.classList.add('hidden'); dot.setAttribute('cx', x(pts[pts.length - 1][0]).toFixed(1)); dot.setAttribute('cy', y(last).toFixed(1)); };
  const at = (px) => {
    const t = t0 + (px - L) / (W - L - R) * (t1 - t0);
    let best = pts[0];
    for (const p of pts) if (Math.abs(p[0] - t) < Math.abs(best[0] - t)) best = p;
    return best;
  };
  const show = (p) => {
    const cx = x(p[0]).toFixed(1);
    cross.setAttribute('x1', cx); cross.setAttribute('x2', cx); cross.classList.remove('hidden');
    dot.setAttribute('cx', cx); dot.setAttribute('cy', y(p[1]).toFixed(1));
    tip.textContent = satPriceText(p[1], unit, coin) + ' · ' + new Date(p[0] * 1000).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    tip.classList.remove('hidden');
    const rect = plot.getBoundingClientRect();
    tip.style.left = Math.min(Math.max(0, Number(cx) / W * rect.width - 70), Math.max(0, rect.width - 170)) + 'px';
  };
  plot.onpointermove = (e) => { const rect = plot.getBoundingClientRect(); show(at((e.clientX - rect.left) / rect.width * W)); };
  plot.onpointerleave = reset;
  plot.onblur = reset;
  plot.onkeydown = (e) => {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    plot._i = Math.min(pts.length - 1, Math.max(0, (plot._i == null ? pts.length - 1 : plot._i) + (e.key === 'ArrowLeft' ? -1 : 1)));
    show(pts[plot._i]);
  };
  const table = document.getElementById('satChartTable');
  const tr = (a, b, tag) => { const row = document.createElement('tr'); [a, b].forEach((v) => { const c = document.createElement(tag); c.textContent = v; row.appendChild(c); }); return row; };
  const t = document.createElement('table');
  t.appendChild(tr('Time', 'Price per SAT', 'th'));
  pts.slice(-24).reverse().forEach((p) => t.appendChild(tr(new Date(p[0] * 1000).toLocaleString(), satPriceText(p[1], unit, coin), 'td')));
  table.replaceChildren(t);
}
// ⭐ COIN SWAP — Bitcoin ↔ Monero in one action, every cost in dollars before anything is sent: the deposit mints USDm on its
// own coin's ledger, and the wallet cashes that USDm out to the other coin on its own (a private Bitcoin deposit first when
// Auto-OPSEC is on). What does not fit a payout piece stays USDm in this wallet.
async function doCoinSwap({ asset, payout, privateDeposit }, { price, usdValue, usdm, cryptoAmt, bps }, rows, requireCurrent) {
  const to = coinSwapTarget(asset)?.sym;
  if (!to) throw Error('This direct coin pair is unavailable.');
  if (to === 'XMR' && !payout) throw Error('Enter the Monero address that receives your XMR.');
  const { bps: currentBps } = await buyTerms(to);
  requireCurrent();
  if (currentBps !== bps) throw Error('The reserve requirement changed. Request a new quote.');
  const mix = asset === 'BTC' && privateDeposit ? await walletCore('wallet_mix_quote', {btc:cryptoAmt}) : null;
  requireCurrent();
  if (asset === 'BTC' && privateDeposit) {
    if (!validMixQuote(mix)) throw Error('A complete private deposit quote is unavailable.');
    usdm = mix.usdm;
  }
  const args = {from:asset, to, usdm_amount:usdm, payout_to:payout};
  const estimate = await walletCore('wallet_coin_swap', {...args, review_id:null});
  requireCurrent();
  const m = estimate;
  const names = ['mint_atomic','incoming_atomic','outgoing_atomic','network_atomic','burn_atomic','gross_atomic'];
  if (!m || m.asset !== asset || m.to !== to || m.payout_to !== payout || m.private !== !!mix ||
      m.backing_bps !== bps || m.decimals !== AMT_DIGITS[to] || !Number.isSafeInteger(m.pieces) || m.pieces < 1 ||
      !names.every(k => validPaymentAmount(m[k])) || (m.retained_atomic !== '0' && !validPaymentAmount(m.retained_atomic)) ||
      !/^(?!0{64}$)[0-9a-f]{64}$/.test(m.review_id || '') || BigInt(m.mint_atomic) !== BigInt(Math.round(usdm * 1e8))) {
    throw Error('The swap estimate does not match this order.');
  }
  const fees = BigInt(m.incoming_atomic) + BigInt(m.outgoing_atomic);
  if (BigInt(m.burn_atomic) + BigInt(m.retained_atomic) + fees + BigInt(m.network_atomic) !== BigInt(m.mint_atomic)) {
    throw Error('The payout, fees and remaining USDm do not balance.');
  }
  const deposit = mix ? cryptoAmt.toFixed(8) + ' BTC' : exactDeposit(m, asset);
  if (!deposit) throw Error('The deposit amount is unavailable.');
  const pay = atomicDecimal(m.gross_atomic,m.decimals) + ' ' + to;
  const lines = [
    {label:'You deposit', usd:Number(deposit.split(' ')[0]) * price, detail:deposit + ' at ' + usdText(price) + ' per ' + asset},
    {label:'Estimated mint', usdAtomic:m.mint_atomic,exact:true,detail:(bps / 100) + '% reserve requirement'},
    {label:'Estimated payout before external fees', usdAtomic:m.burn_atomic,exact:true,
      detail:'≈ ' + pay + ' to ' + (payout || 'your vault') + ' in ' + m.pieces + (m.pieces===1?' piece':' pieces')},
    {label:'Remaining USDm after fees', usdAtomic:m.retained_atomic,exact:true},
    {label:'Wallet fees', usdAtomic:fees,exact:true, detail:'Deposit ' + potDecimal(m.incoming_atomic) + ' USDm · cash-out ' + potDecimal(m.outgoing_atomic) + ' USDm'},
    {label:'Staging and claim fees', usdAtomic:m.network_atomic,exact:true}
  ];
  if (mix) lines.push({label:'Estimated Bitcoin fees',usd:mix.bitcoin_fees_btc*price,cost:true},
    {label:'Stays in your Bitcoin vault',usd:mix.left_in_vault_btc*price});
  const warning = 'The batch price and external network fees can change what you receive. Check the deposit address and amount before sending. ' +
    (asset === 'XMR' ? 'If the deposit never mints, you can reclaim it from Swap history. ' : '') +
    (privateDeposit ? 'Auto-OPSEC is on.' : 'Auto-OPSEC is off. Others may link your deposits and payouts.');
  if (!await confirmCost({title:'Swap ' + asset + ' to ' + to,confirmLabel:'Get deposit address',lines,warning})) {
    if (rows) rows.replaceChildren();
    return {kind:'declined'};
  }
  requireCurrent();
  const q = await walletCore('wallet_coin_swap', {...args, review_id:m.review_id});
  requireCurrent();
  if (mix) {
    if (q?.private !== true || !q.plan?.plan_id) throw Error('Check your private deposit plans before trying again.');
    state.mixPlanId = q.plan.plan_id; renderMixPlans([q.plan]); startMixPoll();
    return {kind:'private_deposit',plan:q.plan};
  }
  if (!q?.swap_id || q.asset !== asset || q.then_pay?.asset !== to || q.then_pay.payout_to !== (payout || 'your vault') ||
      exactDeposit(q, asset) !== deposit || q.usdm_out !== usdm) throw Error('Check your order in Swap history before sending.');
  state.activeSwap = q.swap_id;
  if (rows) renderSwapCard(q);
  startSwapPoll(q.swap_id);
  if (rows) renderSwapHistory();
  return {kind:'deposit',swap:q};
}
function validMixQuote(q) {
  return Number.isSafeInteger(q?.deposits) && q.deposits > 0 &&
    [q.usdm, q.minutes, q.bitcoin_fees_btc].every(v => Number.isFinite(v) && v > 0) &&
    Number.isFinite(q.left_in_vault_btc) && q.left_in_vault_btc >= 0;
}
// ── §BR-6 — ADD MONEY WITH BITCOIN, PRIVATELY. Every cost in dollars before the user sends anything; then one address to
// send to, and the wallet does the rest (mixing rounds with other people, each private deposit minting on its own).
async function doPrivateBtcDeposit(btc, px, rows, requireCurrent) {
  const q = await walletCore('wallet_mix_quote', { btc });
  requireCurrent();
  // The SAT preview can legitimately have no USDm mark. A USDm deposit
  // requires a priced payout and the complete fee estimate.
  if (!validMixQuote(q)) {
    throw new Error('A complete private deposit quote is unavailable. Check the amount and try again.');
  }
  if (!(await confirmCost({ title: 'Add money with Bitcoin, privately', confirmLabel: 'Get my private deposit address',
    lines: [{ label: 'You send', usd: btc * px, detail: '≈ ' + btc.toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' BTC from any wallet or exchange' },
      { label: 'You receive', usd: Number(q.usdm), detail: Number(q.usdm).toLocaleString(undefined, { maximumFractionDigits: 2 }) + ' USDm in ' + q.deposits + ' private deposit(s)' },
      { label: 'Bitcoin network fees', usd: Number(q.bitcoin_fees_btc) * px, detail: 'paid to Bitcoin miners; the mixing itself is free' },
      { label: 'Stays in your Bitcoin vault', usd: Number(q.left_in_vault_btc) * px, detail: 'under 0.0001 BTC is not deposited' },
      appFeeLine('Wallet fee (0.10%, once each deposit mints)', Number(q.usdm) * 0.001)],
    warning: 'Making your deposit private takes about ' + Math.ceil(Number(q.minutes)) + ' min with this wallet open. Send Bitcoin only, to the address on the next screen.' }))) {
    if (rows) rows.replaceChildren();
    return {kind:'declined'};
  }
  requireCurrent();
  const r = await walletCore('wallet_mix_start');
  requireCurrent();
  if (!walletReplyOk(r) || !r.plan?.plan_id) throw Error('Check your private deposit plans before trying again.');
  state.mixPlanId = r.plan.plan_id;
  renderMixPlans([r.plan]);
  startMixPoll();
  return {kind:'private_deposit',plan:r.plan,quote:q};
}
function renderMixPlans(plans) {
  const rows = document.getElementById('buyRows'); if (!rows) return;
  rows.innerHTML = (plans || []).map(p => '<div class="settings-row mix-plan" data-mix="' + escapeHtml(p.plan_id || '') + '">' +
    '<div class="mix-head"><b>Private Bitcoin deposit</b>' + (p.note ? '<span class="mix-status">' + escapeHtml(p.note) + '</span>' : '') + '</div>' +
    (p.status === 'awaiting_funds' ? '<div class="mix-addr mono selectable">' + escapeHtml(p.receive_address || '') + '</div><button class="chip mix-copy" data-copy="' + escapeHtml(p.receive_address || '') + '">Copy address</button>' : '') +
    '<div class="mix-progress muted">' + (p.rounds_done || 0) + ' step(s) done · ' + (p.minting || 0) + ' private deposit(s) minting · ' + (p.minted || 0) + ' minted' +
    (p.left_in_vault_btc > 0 ? ' · ' + Number(p.left_in_vault_btc).toFixed(8) + ' BTC stays in your vault' : '') + '</div></div>').join('');
  rows.querySelectorAll('[data-copy]').forEach(b => b.addEventListener('click', () => { try { navigator.clipboard.writeText(b.dataset.copy); b.textContent = 'Copied'; } catch (_) {} }));
}
let _mixPoll = null;
// While the wallet is INSIDE a round its output must reach the coordinator inside the outputs window (the send time is drawn
// at random up to 8 s before the window closes) and its signature inside the signing window, so the poll runs every second
// then; otherwise every 5 s. A 5 s poll could miss the 8 s margin and the round's transaction left this wallet's deposit out
// (MEASURED in the shipped add-money flow) — the coin stays the user's, but the round is lost for everyone in it.
function startMixPoll() {
  if (_mixPoll) return;
  const tick = async () => {
    let again = true, fast = false;
    try {
      const r = await walletCore('wallet_mix_progress');
      // a plan is open while it mixes OR while a finished round's deposit is still minting (the core mints them each poll)
      const open = (r.plans || []).filter(p => p.status !== 'done' || Number(p.minting || 0) > 0);
      if (state.view === 'buy' || !state.view) renderMixPlans(r.plans || []);
      fast = open.some(p => p.in_round);
      if (!open.length) { again = false; renderSwapHistory(); }
    } catch (_) {}
    _mixPoll = again ? setTimeout(tick, fast ? 1000 : 5000) : null;
  };
  _mixPoll = setTimeout(tick, 0);
}
// a wallet reopened mid-mix keeps mixing
setTimeout(() => { walletCore('wallet_mix_progress').then(r => { if ((r.plans || []).some(p => p.status !== 'done')) startMixPoll(); }).catch(() => {}); }, 4000);

// ── BROWSER / LAUNCHPAD — imported from the old pre-greenfield wallet (build-1261/renderer, user-authorized
// 2026-07-18). The MoneroUSD Launchpad: the SAME verified-dApp registry + card grid + browser chrome as the old
// wallet. Each app offers BOTH paths (user 2026-07-18): the clearnet domain (opened as the normal https:// site)
// AND the node's SOVEREIGN mirror — served locally by THIS wallet's own node on 127.0.0.1:27752 (`usdmd-node
// serve-sites`), private + node-first, only in sovereign mode. The shield button toggles between them; both are
// always available. The apps' backend is the node's WHIR-only PQ RPC (the old VPS backend is retired).
// The address of this wallet's own node's site host (it serves the apps and the native coins' marks on this computer
// only). The address is the CORE's to say: the shell that hosts this page may state it before any script runs
// (`__MONEROUSD_SITE_HOST__`), and the core's network descriptor states it again (`learnSiteHost`); the number written
// here is only what both say on an ordinary install.
// TWO-PARTY-REVIEWED: this is product code naming an address, not a test. Its two parties (this page and the site host
// process it names) are exercised together, as two processes, by the real-node check `web3-connect`.
let SOVEREIGN_BASE = (typeof window !== 'undefined' && /^http:\/\/127\.0\.0\.1:\d{2,5}$/.test(String(window.__MONEROUSD_SITE_HOST__ || '')))
  ? window.__MONEROUSD_SITE_HOST__ : 'http://127.0.0.1:27752';
// Take the site host's address from the core's network descriptor (`wallet_network_info`): an address on this computer,
// or it is ignored.
function learnSiteHost(info) {
  const h = info && info.site_host;
  if (typeof h === 'string' && /^http:\/\/127\.0\.0\.1:\d{2,5}$/.test(h)) SOVEREIGN_BASE = h;
  return info;
}
// Real dApp logos — inline SVG data URIs (self-contained, no remote fetch → renders under the wallet CSP),
// ported 1:1 from the old wallet's launchpad marks (user-authorized design port). Each tile shows its true
// brand mark; the letter chip renders via onerror only if a mark ever fails to decode (an inline data-URI won't).
const ION_LOGO_SVG = 'data:image/svg+xml;utf8,' + encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><defs><linearGradient id="ig" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#FF7A00"/><stop offset="100%" stop-color="#c44d00"/></linearGradient></defs><rect width="40" height="40" rx="8" fill="#1a1a1a"/><path d="M11 16 H27 l-4 -4 M29 24 H13 l4 4" fill="none" stroke="url(#ig)" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg>');
const EXPLORER_LOGO_SVG = 'data:image/svg+xml;utf8,' + encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><defs><linearGradient id="eg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#FF6600"/><stop offset="100%" stop-color="#c44d00"/></linearGradient></defs><rect width="40" height="40" rx="8" fill="#1a1a1a"/><circle cx="16" cy="16" r="8" fill="none" stroke="url(#eg)" stroke-width="2.5"/><path d="M22 22 L31 31" stroke="url(#eg)" stroke-width="3" stroke-linecap="round"/><circle cx="16" cy="16" r="3" fill="url(#eg)"/></svg>');
const MONEROUSD_ORG_LOGO_SVG = 'data:image/svg+xml;utf8,' + encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><defs><linearGradient id="og" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#FF6600"/><stop offset="100%" stop-color="#a03800"/></linearGradient></defs><rect width="40" height="40" rx="8" fill="#1a1a1a"/><polygon points="20,6 33,13.5 20,21 7,13.5" fill="url(#og)" opacity="0.35"/><polygon points="20,13 33,20.5 20,28 7,20.5" fill="url(#og)" opacity="0.65"/><polygon points="20,20 33,27.5 20,35 7,27.5" fill="url(#og)"/><text x="20" y="31.5" text-anchor="middle" font-family="system-ui,sans-serif" font-weight="800" font-size="10" fill="#fff">$</text></svg>');
const IDE_LOGO_SVG = 'data:image/svg+xml;utf8,' + encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><rect width="40" height="40" rx="8" fill="#1a1a1a"/><polygon points="20,5 35,13.5 35,26.5 20,35 5,26.5 5,13.5" fill="none" stroke="#FF6600" stroke-width="2"/><polygon points="20,11 30,16.5 30,25.5 20,31 10,25.5 10,16.5" fill="#FF6600" fill-opacity="0.18" stroke="#FF6600" stroke-width="1.5"/><text x="20" y="24" text-anchor="middle" font-family="ui-monospace,monospace" font-weight="800" font-size="8" fill="#FF6600">IDE</text></svg>');
const SOVEREIGN_LOGO_SVG = 'data:image/svg+xml;utf8,' + encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><defs><linearGradient id="sg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#8b5cf6"/><stop offset="100%" stop-color="#5b21b6"/></linearGradient></defs><rect width="40" height="40" rx="8" fill="#1a1a1a"/><path d="M20 7 l10 4 v7 c0 6 -4 11 -10 14 c-6 -3 -10 -8 -10 -14 v-7 z" fill="none" stroke="url(#sg)" stroke-width="2.2" stroke-linejoin="round"/><path d="M16 20 l3 3 l6 -7" fill="none" stroke="url(#sg)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>');
const LETTER_LOGO_SVG = 'data:image/svg+xml;utf8,' + encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><defs><linearGradient id="lgt" x1="4" y1="2" x2="44" y2="46" gradientUnits="userSpaceOnUse"><stop stop-color="#ffb15c"/><stop offset="0.45" stop-color="#ff7a00"/><stop offset="1" stop-color="#b53e00"/></linearGradient><linearGradient id="lgs" x1="20" y1="22" x2="28" y2="30" gradientUnits="userSpaceOnUse"><stop stop-color="#ffb15c"/><stop offset="1" stop-color="#c44d00"/></linearGradient></defs><rect x="2" y="2" width="44" height="44" rx="13" fill="url(#lgt)"/><rect x="2.75" y="2.75" width="42.5" height="42.5" rx="12.25" fill="none" stroke="#fff" stroke-opacity="0.22" stroke-width="1.5"/><rect x="12" y="15.5" width="24" height="18" rx="3.4" fill="none" stroke="#fff" stroke-width="2.7"/><path d="M13.2 17.6 L24 26 L34.8 17.6" fill="none" stroke="#fff" stroke-width="2.7" stroke-linecap="round" stroke-linejoin="round"/><circle cx="24" cy="26" r="4.2" fill="#fff"/><circle cx="24" cy="26" r="2.5" fill="url(#lgs)"/></svg>');
const FAUCET_LOGO_SVG = 'data:image/svg+xml;utf8,' + encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><defs><linearGradient id="fcl" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#3ddc84"/><stop offset="100%" stop-color="#16a34a"/></linearGradient></defs><rect width="40" height="40" rx="8" fill="#1a1a1a"/><path d="M14 11 h12 v4 l-4 4 v6 a2 2 0 0 1 -4 0 v-6 l-4 -4 z" fill="none" stroke="url(#fcl)" stroke-width="2.1" stroke-linejoin="round"/><circle cx="20" cy="31" r="1.7" fill="url(#fcl)"/></svg>');
const LAUNCHPAD_APPS = [
  { id: 'ion-swap', site: 'ionswap-monerousd-org', url: 'https://ion.monerousd.org', logo: ION_LOGO_SVG, name: 'Ion Swap', verified: true,
    blurb: 'Swap coins, trade tokens, turn a photo into an NFT collection · private by default', tags: ['Swap', 'Tokens', 'NFTs'] },
  { id: 'explorer', site: 'explorer-monerousd-org', url: 'https://explorer.monerousd.org', logo: EXPLORER_LOGO_SVG, name: 'Block Explorer', verified: true,
    blurb: 'Inspect blocks, txes, and tokens on the MoneroUSD chain', tags: ['Data', 'Tools'] },
  { id: 'monerousd-org', site: 'monerousd-org', url: 'https://monerousd.org', logo: MONEROUSD_ORG_LOGO_SVG, name: 'MoneroUSD.org', verified: true,
    blurb: 'The privacy stablecoin — whitepaper, mining, reserves, download', tags: ['Docs', 'Home'] },
  { id: 'monerousd-ide', site: 'ide-monerousd-org', url: 'https://ide.monerousd.org', logo: IDE_LOGO_SVG, name: 'MoneroUSD IDE', verified: true,
    blurb: 'Build dark contracts. Publish sovereign sites. Strengthen the peg.', tags: ['Dev tools', 'DSOL', 'Publish'] },
  { id: 'letter', site: 'letter-monerousd-org', url: 'https://letter.monerousd.org', verified: true, name: 'Letter', logo: LETTER_LOGO_SVG,
    blurb: 'Send a letter — 100% private P2P messaging, PQ-sealed end-to-end, zero metadata', tags: ['Messaging', 'Private', 'PQ'] },
  { id: 'faucet', site: 'faucet-monerousd-org', url: 'https://faucet.monerousd.org', verified: true, name: 'Testnet Tap', logo: FAUCET_LOGO_SVG, testnetOnly: true,
    blurb: 'Get free testnet USDm sent to any wallet address — testnet-only, no node or funding needed', tags: ['Dev tools', 'Testnet', 'Faucet'] },
  { id: 'sovereign', site: null, url: null, native: true, logo: SOVEREIGN_LOGO_SVG, name: 'Sovereign', verified: true,
    blurb: 'Open and publish .mud sites nobody can take down, served by your own node. Drop a folder to go live.', tags: ['Publish', 'Browse', 'Veil'] },
];
const _lpState = { sovereign: false };            // false = clearnet (normal domain); true = node-served mirror
function sovUrl(app) { return SOVEREIGN_BASE + '/' + app.site + '/'; }
// ⛔⛔⛔ THE NODE IS THE BACKEND — a dApp we host locally is NEVER fetched over clearnet.
//
// Every tile resolved to `app.url` (a public https:// domain) unless the user had manually flipped the
// Sovereign Hosting toggle. So the default path for the testnet faucet was an outbound clearnet request to
// faucet.monerousd.org: it broke the onion-only rule the whole transport is built on, made an in-wallet tile
// depend on a host we do not control, and left the tile dead whenever that host was unreachable — which read
// as "the faucet is broken" while the faucet itself was fine.
//
// If we ship the site (`app.site`), it is served by THIS user's own node on loopback. `app.url` remains only
// for tiles we do not host, and the toggle now only affects those.
function appUrl(app) { return app.site ? sovUrl(app) : app.url; }
function normBrowserUrl(v) {
  v = (v || '').trim();
  if (!v) return '';
  // TWO-PARTY-REVIEWED: this only reads the address the user typed; no second party is involved.
  // A MonerousD Veil site: `name.mud` or `name.mud/page` is served by this wallet's own node, every byte checked
  // against the root the chain anchors for that name. Nothing leaves the machine to find out whose site it is.
  const mud = /^([a-z0-9_-]+)\.mud(\/.*)?$/i.exec(v.replace(/^[a-z][a-z0-9+.-]*:\/\//i, ''));
  if (mud) return veilBase() + '/mud/' + mud[1].toLowerCase() + (mud[2] || '/');
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return v;
  if (/^(localhost|127\.|\[::1\]|0\.0\.0\.0)/i.test(v)) return 'http://' + v;
  return 'https://' + v;
}
// Open a clearnet url as the real domain — Tauri opener/shell if present, else a new browser context.
function openExternal(url) {
  try {
    const T = window.__TAURI__;
    if (T && T.opener && T.opener.openUrl) { T.opener.openUrl(url); return; }
    if (T && T.shell && T.shell.open) { T.shell.open(url); return; }
    if (T && T.core && T.core.invoke) { T.core.invoke('plugin:opener|open_url', { url }); return; }
  } catch (e) { void e; }
  window.open(url, '_blank', 'noreferrer');
}
function browserViewportEl() { return document.getElementById('browserViewport'); }

// ── EMBEDDED dApp WEBVIEW bridge ───────────────────────────────────────────────────────────────────────────
// Each launchpad app renders in a REAL Tauri child webview (a TOP-LEVEL browsing context, exactly like the old
// Electron <webview>) — NOT an <iframe>. `dapp_show/navigate/bounds/hide` are Rust commands; the webview floats
// over #browserViewport at the rect we report, and re-syncs on resize / when returning to the Browser tab. This
// is why the sovereign node's CSP `frame-ancestors 'none'` (kept for privacy) no longer blanks the app: a
// webview is not a nested frame. Both networks embed here — sovereign (127.0.0.1:27752/<site>/) AND the real
// clearnet subdomain (ion.monerousd.org …); the shield toggles which.
// `nav` is what the open app last reported about its OWN pages (`monerousd:navstate`, sites' lib/wallet-nav.js): how many
// steps back it can take and how many forward. null = the page in the frame has not reported (it does not carry the script).
const _dapp = { url: null, history: [], pos: -1, nav: null, fromSovereign: false, page: { depth: 0, top: 0, len: 0, step: 0, loaded: false } };  // current app URL (null on the grid) + a wallet-level nav stack.
function _tauriInvoke(cmd, args) {
  try {
    const T = window.__TAURI__;
    if (T && T.core && T.core.invoke) return T.core.invoke(cmd, args || {});
  } catch (e) { void e; }
  return null;                 // non-Tauri context (e.g. a plain-browser harness) — no embedded webview.
}

// ── Node-first dApp provider bridge ─────────────────────────────────────────────
// A launchpad app framed in the Browser tab (clearnet ion.monerousd.org, explorer,
// ide, …) is a FOREIGN origin — the parent can't staple `window.monerousd` onto it.
// So we speak the MetaMask-style postMessage protocol: the framed page posts
// {type:'monerousd:rpc', id, method, params} and the wallet ANSWERS it against the
// LOCAL NODE. This is what makes "the clearnet backend = the blockchain": the VPS
// ships only the static frontend bytes at the domain; every balance / price / pool /
// token / swap / connect call is serviced here by the chain, never the VPS. The
// wallet stays the gatekeeper — a spend routes through dapp_provider_transfer, which
// clears the wallet's own auth gate, so a remote page can never move funds silently.
function _isDappOrigin(origin) {
  if (!origin) return false;
  try {
    const h = new URL(origin).hostname;
    // ⛔ DB-373: ONLY this user's own node serves the apps the bridge answers (every launchpad tile names a `site` the
    // node serves on loopback). A clearnet `*.monerousd.org` origin was trusted here, so any page served from — or a DNS
    // hijack of — any such host could call the wallet bridge.
    return h === '127.0.0.1' || h === 'localhost' || h === '[::1]';
  } catch (e) { console.debug('[dapp-bridge] bad origin', origin, e); return false; }
}
// ── SAFE BROWSING ON THE VEIL (user 2026-11-12: "Add some securities to browsing so browsing doesnt open you up to
// losing your funds or getting your computer hacked. The goal is safe private browsing.") ──────────────────────────
// A `.mud` site is anyone's code, served from the same loopback address as this wallet's own apps. The wallet treats it
// as a stranger: (1) its frame is sandboxed (an opaque origin of its own: no app's or other site's storage, no
// camera, microphone, payment or clipboard, no popups, no downloads, and it cannot navigate this window); (2) the
// bridge answers it as THAT NAMED SITE, not as one of the wallet's apps: it may read public chain facts; it sees this
// wallet's address or balance only after the person allows that site by name, for this visit; it may ASK for a
// payment, which the person approves or not, naming the site and the amount; everything else an app may do (letters,
// swaps, names, tokens, app back ends) is refused to it. The node serves its pages under a matching policy
// (`sovereign.rs`, `veil_csp`: nothing sent anywhere, code only from the site's own path, programs served as text).
// Nothing a page says can make the wallet pay, sign, reveal or install: every one of those is a sheet the person
// answers, and the wallet never asks for recovery words.
// Where `.mud` pages are served: inside the app, by the wallet core's own `veil:` scheme on every device (desktop and
// phone alike, `src-tauri/src/veil_site.rs` serve_scheme); outside it (a browser preview), by the node's site host.
let _veilBase = null;
function veilBase() {
  if (_veilBase) return _veilBase;
  try {
    const T = window.__TAURI__;
    if (T && T.core && typeof T.core.convertFileSrc === 'function') _veilBase = T.core.convertFileSrc('', 'veil').replace(/\/+$/, '');
  } catch (_) { /* not inside the app */ }
  return _veilBase || SOVEREIGN_BASE;
}
window.veilBase = veilBase;
function _veilOf(url) {
  const u = String(url || '');
  for (const base of [veilBase(), SOVEREIGN_BASE]) {
    if (u.indexOf(base + '/mud/') !== 0) continue;
    const m = /^([a-z0-9_-]+)(\/|$)/i.exec(u.slice(base.length + 5));
    if (m) return m[1].toLowerCase();
  }
  return null;
}
const _veilGrants = new Map();   // site name → true once the person let it see this wallet's address, this run only
const VEIL_READS = new Set(['getNetwork', 'getHeight', 'qrSvg']);
const VEIL_IDENTITY = new Set(['connect', 'getAddress', 'listAddresses', 'getBalance', 'newAddress']);
async function _veilSiteCall(name, method, p) {
  const site = name + '.mud';
  if (VEIL_READS.has(method)) return _dappProviderCallTracked(method, p);
  if (VEIL_IDENTITY.has(method) || method === 'transfer' || method === 'signAndBroadcast') {
    if (!_veilGrants.get(name)) {
      const yes = await confirmCost({ title: site + ' wants to see your address and balance', confirmLabel: 'Allow for this visit',
        lines: [{ label: 'Cost', usd: 0, detail: 'nothing is spent' }],
        warning: site + ' is a site on the Veil, not one of your wallet\'s own apps. A site that knows your address can recognise you when it sees it again.' });
      if (!yes) throw new Error('USER_DECLINED: the user did not allow ' + site);
      _veilGrants.set(name, true);
    }
    if (method === 'transfer' || method === 'signAndBroadcast') {
      return reviewAppPayment(p, site);
    }
    return _dappProviderCallTracked(method, p);
  }
  // ⭐ ITS OWN BACK END (Veil spec §12): the contract the site's `veil.json` binds, and only that one. A read is answered
  // from the back end's state as this wallet reads it from its own node (checked against the chain); a write is a call
  // the person approves in dollars; a person's own data is sealed by their wallet before it is written.
  const toHex = (t) => Array.from(new TextEncoder().encode(String(t))).map(b => b.toString(16).padStart(2, '0')).join('');
  if (method === 'backendRead') return _tauriInvoke('veil_backend_read', { name, keys: Array.isArray(p.keys) ? p.keys.slice(0, 256) : [] });
  if (method === 'seal') return _tauriInvoke('veil_seal', { name, text: String(p.text == null ? '' : p.text) });
  if (method === 'open') return _tauriInvoke('veil_open', { name, sealed: String(p.sealed || '') });
  if (method === 'backendCall') {
    const entry = String(p.entrypoint || '').slice(0, 64);
    if (!entry) throw new Error('BAD_REQUEST: a back-end call names an entrypoint');
    const argvHex = p.argvHex != null ? String(p.argvHex) : toHex(p.argv == null ? '' : p.argv);
    if (argvHex.length > 8192) throw new Error('BAD_REQUEST: a back-end call carries at most 4096 bytes');
    const price = await _tauriInvoke('veil_backend_price', { name });
    const fee = Math.max(0, Number(price && price.publisher_fee_atomic) || 0) / 1e8;
    if (!(await confirmCost({ title: site + ' asks to save this (' + entry + ')', confirmLabel: 'Save',
      lines: [{ label: 'Back-end fee (to its publisher, ' + String(price && price.cid || '').slice(0, 10) + '…)', usd: fee, cost: true }, feeLine()],
      warning: 'This writes to ' + site + '\'s back end on the chain. What it keeps is hidden from the chain; everyone this site serves can read what is not sealed to you. The fee is paid only if the chain accepts it.' }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
    return _tauriInvoke('veil_backend_call', { name, entrypoint: entry, argvHex });
  }
  throw new Error('REFUSED: ' + site + ' is a site on the Veil. It may read the chain and its own back end, ask to see your address, and ask you to approve a payment or a write to its back end; nothing else.');
}
// App-backend proxy to the node's SOVEREIGN server (:27752) — the surface that serves the apps'
// /api/config, /api/prices, /api/tokens, /rpc/… routes with real node logic. The tx-node (:27780,
// nodeRpc) serves get_height/submit. BOTH are THIS wallet's own co-located node → the app's backend
// IS the chain, zero VPS. In Tauri → the Rust dapp_provider_api proxy (loopback, no CORS); else fetch.
async function sovApi(path, body) {
  if (IN_TAURI) return _tauriInvoke('dapp_provider_api', { path, body: body || '' });
  const res = await fetch(SOVEREIGN_BASE + path, {
    method: body ? 'POST' : 'GET',
    headers: body ? { 'content-type': 'application/json' } : undefined,
    body: body || undefined,
  });
  return res.json();
}
// Map one provider method → a node-backed result. Reads hit the node RPC; a spend
// clears the wallet auth gate inside dapp_provider_transfer.
// Every app request that moves value gets its line in the chain-decided tray (wallet audit D8): sent, then carried (or
// refused) as the chain says. Read requests and quotes add nothing.
const _APP_MOVES = { sendAsset: 'Sending a token',
  nativeSwap: 'Swap', swapExecute: 'Swap', ionSwap: 'Swap', ionBuy: 'Buy', ionSell: 'Sell', ionAdd: 'Adding to a pool',
  ionRemove: 'Taking out of a pool', ionRemoveLocked: 'Taking out of a pool', ionLock: 'Locking pool liquidity',
  ionUnlock: 'Unlocking pool liquidity', ionLaunch: 'Launching a pool', ionClaim: 'Claiming pool earnings',
  orderPost: 'Order', ladderPost: 'Orders', createCollection: 'Creating a collection', dirRegister: 'Registering a name',
  profileSet: 'Saving your profile', claimStakeReward: 'Claiming your stake reward' };
// Only the direct USDm deposit has a single wallet credit as its destination.
// A cash-out plan or the intermediate mint of a two-leg swap cannot prove delivery.
function trackNativeOrder(label, out, from, to) {
  if (out?.kind === 'wallet_page' || out?.kind === 'declined') return;
  const q = out?.swap, id = q?.swap_id, units = paymentUnits(String(q?.usdm_out));
  if (out?.kind !== 'deposit' || to !== 'USDm' || !from || q?.asset !== from || q.then_pay != null ||
      q.coin_atomic != null || typeof id !== 'string' || !id.trim() || !units) {
    trackPending(label,() => ({observed:'Delivery unverified. Check your swap or plan.'}));
    return;
  }
  const deadline = Date.now() + 180000, {signal} = _activitySession;
  const unknown = {observed:'Credit unverified. Check Swap history.'};
  trackPending(label,async () => {
    const left = deadline - Date.now();
    if (left <= 0) return unknown;
    const r = await pendingWalletRead(() => selectedSwap(id),signal,left).catch(() => null);
    if (Date.now() >= deadline) return unknown;
    if (!r || r.asset !== from || r.then_pay != null || r.redeem != null ||
        !verifiedSwapCredit(r) || r.credit_atomic !== String(units)) return null;
    return 'landed';
  },'USDm credit final');
}
async function _dappProviderCallTracked(method, params, ctx) {
  const session = _activitySession, net = state.net;
  const from = params?.from, to = params?.to;
  const out = await _dappProviderCall(method, params, ctx);
  if (session !== _activitySession || net !== state.net || !Object.hasOwn(_APP_MOVES,method)) return out;
  const label = _APP_MOVES[method];
  if (method.startsWith('ion')) trackPending(label, ionDeliveryCheck(out), 'final payout received');
  else if (method === 'nativeSwap') trackNativeOrder(label, out, from, to);
  else trackPending(label,() => ({observed:'Result unverified. Check Activity.'}));
  return out;
}
// The Activity site and the tray can request the same full balance scan.
// Share only a read still running in this wallet and network. No completed
// answer survives a poll, wallet switch, restart or network change.
let ionOrderRead = null;
async function readIonOrders() {
  const session = _activitySession, net = state.net;
  const current = () => session === _activitySession && !session.signal.aborted &&
    net === state.net && !state.openingWallet;
  if (!current()) throw Error('Wait for the wallet to finish opening.');
  let slot = ionOrderRead;
  if (!slot || slot.session !== session || slot.net !== net) {
    let timer, cancel;
    const interrupted = new Promise((_, reject) => {
      cancel = () => reject(Error('Wallet changed during the order read.'));
      session.signal.addEventListener('abort',cancel,{once:true});
      timer = setTimeout(()=>reject(Error('Order read timed out.')),25000);
    });
    slot = {session,net};
    ionOrderRead = slot;
    slot.read = Promise.race([walletCore('dapp_provider_ion_orders'),interrupted]).finally(()=>{
      clearTimeout(timer);
      session.signal.removeEventListener('abort',cancel);
      if (ionOrderRead === slot) ionOrderRead = null;
    });
  }
  const reply = await slot.read;
  if (!current()) throw Error('Wallet changed during the order read.');
  return structuredClone(reply);
}

// Order acknowledgements and change are separate from the actual payout.
// Never carry one wallet's receipts across a session or infer success after eviction.
function ionDeliveryCheck(out) {
  const deadline = Date.now() + 180000;
  const ids = Array.isArray(out?.orders) ? out.orders.map(o=>typeof o==='string'?o:o?.order_id) : [out?.order_id];
  const unknown = {observed:'Payout unverified. Check Activity and balances.'};
  const group = out?.complete === true && out.left_shares === '0' && out.accepted === true;
  const deposit = out?.status === 'OK' && out.parts_sent === ids.length && out.orders?.every?.(o=>o?.accepted === true);
  const valid = confirmedWalletRead(out) && (Array.isArray(out.orders) ? group || deposit : out.accepted === true) &&
    ids.length && ids.every(s=>typeof s==='string' && /^[0-9a-f]{64}$/.test(s) && !/^0+$/.test(s)) &&
    new Set(ids).size === ids.length;
  return async () => {
    if (!valid || Date.now() >= deadline) return unknown;
    const reply = await readIonOrders();
    if (!confirmedWalletRead(reply) || !Array.isArray(reply.orders)) return null;
    for (const id of ids) {
      const rows = reply.orders.filter(o=>o.order_id === id);
      if (rows.length !== 1 || rows[0].final !== true) return null;
      const o = rows[0];
      if (o.outcome === 'refunded' || o.outcome === 'fallback') return {observed:'Refund or alternate payout. Check Activity.'};
      if (o.settled !== true || o.outcome !== 'delivered' || !o.paid?.length) return null;
    }
    return 'landed';
  };
}
function ionUnits(value) {
  const text = typeof value === 'string' ? value.trim() : Number.isSafeInteger(value) ? String(value) : '';
  if (!bondUnits(text)) throw Error('Cannot read the exact amount. Nothing was sent.');
  return BigInt(text);
}

function bookRequest(p) {
  const assetAHex = String(p.assetA || '').toLowerCase(), assetBHex = String(p.assetB || '').toLowerCase();
  const fromLevel = p.fromLevel ?? 0, span = p.span ?? 16, budget = String(ionUnits(p.budget));
  if (![assetAHex,assetBHex].every(t => /^[0-9a-f]{48}$/.test(t)) || assetAHex === assetBHex ||
      budget === '0' || (p.oneOrder !== undefined && typeof p.oneOrder !== 'boolean') ||
      !Number.isSafeInteger(fromLevel) || !Number.isSafeInteger(span) ||
      fromLevel < 0 || span < 1 || fromLevel + span > 64) throw Error('Invalid swap request. Nothing was sent.');
  return {assetAHex,assetBHex,budget,fromLevel,span,...(p.oneOrder ? {oneOrder:true} : {})};
}

// The protocol charges a fee on each order, already included in what the
// taker pays. The wallet separately charges on the USDm side of accepted fills.
function bookReview(args,minOut,q) {
  const r = q?.review, bad = () => { throw Error('Cannot verify this swap quote. Nothing was sent.'); };
  if (!confirmedWalletRead(q) || q.liquidity !== true || !confirmedWalletRead(r) ||
      r.assetA !== args.assetAHex || r.assetB !== args.assetBHex || r.budget !== args.budget ||
      r.span !== args.span || r.fromLevel !== args.fromLevel ||
      (r.oneOrder ?? false) !== (args.oneOrder ?? false) || (args.oneOrder && q.rungs !== 1) ||
      ![r.paid,r.received,r.trading,r.wallet].every(bondUnits) ||
      !Array.isArray(r.fills) || !r.fills.length || r.fills.length !== q.rungs) bad();
  let paid = 0n, trading = 0n, received = 0n;
  for (const fill of r.fills) {
    if (!Array.isArray(fill) || fill.length !== 3 || !fill.every(bondUnits) || fill[0] === '0' || fill[2] === '0') bad();
    if (BigInt(fill[2]) < BigInt(minOut))
      throw Error('An order could deliver less than your minimum. Nothing was submitted.');
    paid += BigInt(fill[0]) + BigInt(fill[1]);
    trading += BigInt(fill[1]);
    received += BigInt(fill[2]);
  }
  const payCash = r.assetB === USDM_ASSET_TAG_HEX, getCash = r.assetA === USDM_ASSET_TAG_HEX;
  const cash = payCash ? paid : getCash ? received : 0n;
  if (String(paid) !== r.paid || String(received) !== r.received || String(trading) !== r.trading ||
      paid > BigInt(args.budget) || received < BigInt(minOut) || String(cash * 25n / 10000n) !== r.wallet) bad();
  const lines = [bookLeg('You pay including trading fees',r.assetB,r.paid),
    bookLeg('You receive before wallet fees',r.assetA,r.received),
    bookLeg('Trading fee included above',r.assetB,r.trading),
    {label:'Wallet fee (0.25% of USDm)',usdAtomic:r.wallet,exact:true,detail:APP_FEE_DETAIL}];
  if (payCash || getCash) {
    const net = payCash ? paid + BigInt(r.wallet) : received - BigInt(r.wallet);
    if (!bondUnits(String(net))) bad();
    lines.push(bookLeg(payCash ? 'Total USDm cost' : 'Net USDm proceeds',USDM_ASSET_TAG_HEX,String(net)));
  }
  if (q.rungs > 1) {
    lines.push(bookLeg('Minimum per order before wallet fees',r.assetA,minOut));
    const label = tag => tag === USDM_ASSET_TAG_HEX ? 'USDm' : tag;
    for (const [price,fee,lot] of r.fills) {
      const cost = String(BigInt(price) + BigInt(fee));
      lines.push({label:'Separate order',exact:true,usdAtomic:payCash ? cost : getCash ? lot : null,
        detail:potDecimal(cost)+' '+label(r.assetB)+' → '+potDecimal(lot)+' '+label(r.assetA)});
    }
  }
  return lines;
}

function bookLeg(label,tag,n) {
  return {label, usdAtomic:tag===USDM_ASSET_TAG_HEX ? n : null, exact:true,
    detail:potDecimal(n)+' · '+(tag===USDM_ASSET_TAG_HEX ? 'USDm' : tag)};
}

function ionOrderFee(quote) {
  const parts = quote?.parts, fee = ionUnits(quote?.fee_atomic);
  if (!Number.isSafeInteger(parts) || parts < 1 || parts > 4294967295 ||
      fee !== BigInt(parts) * BigInt(paymentUnits(String(NETWORK_FEE_USD)))) {
    throw Error('Cannot verify the total network fee. Nothing was sent.');
  }
  return {label:'Maximum network fee',usdAtomic:fee,exact:true,
    detail:parts+(parts === 1 ? ' order' : ' orders')+' at '+usdExactText(NETWORK_FEE_USD)+' each'};
}

// Each order without USDm principal carries an extra unit for the
// creator, independent of the pool's percentage fee and the network fee.
function ionCreatorLine(snapshot,parts=1) {
  const cost = snapshot?.order_cost;
  const unit = ionUnits(cost?.creator_atomic), network = ionUnits(cost?.network_atomic);
  if (!confirmedWalletRead(cost) || !unit || network !== BigInt(paymentUnits(String(NETWORK_FEE_USD))) ||
      !Number.isSafeInteger(parts) || parts<1 || !bondUnits(String((network+unit)*BigInt(parts))))
    throw Error('Cannot verify the USDm cost of the order. Nothing was sent.');
  return {label:'Creator payment',usdAtomic:unit*BigInt(parts),exact:true,unit,
    detail:'Maximum USDm debit '+usdAtomicText((network+unit)*BigInt(parts))};
}

function ionReviewedPool(snapshot,token) {
  const pool = snapshot?.pool;
  if (!confirmedWalletRead(snapshot) || snapshot.status !== 'OK' || snapshot.ready !== true || snapshot.found !== true ||
      !/^[0-9a-f]{64}$/.test(token) || pool?.token !== token || !['pool','curve'].includes(pool.kind)) {
    throw Error('Cannot verify this pool. Nothing was sent.');
  }
  return pool;
}

// Read each rate from this wallet's pool snapshot. The parts must
// reconcile with both the reported total and that pool's schedule.
function ionTradeRate(snapshot,token) {
  const pool = ionReviewedPool(snapshot,token), fee = pool.fee, schedule = snapshot.fees?.[pool.kind];
  const parts = ['pool_bps','creator_bps','protocol_bps','publisher_bps'];
  if (![...parts,'total_bps'].every(k => Number.isSafeInteger(fee?.[k]) && fee[k] >= 0 && fee[k] < 10000 &&
        fee[k] === schedule?.[k]) || parts.reduce((n,k)=>n+fee[k],0) !== fee.total_bps) {
    throw Error('Cannot verify this pool and its fees. Nothing was sent.');
  }
  return fee.total_bps;
}

// The token quantity is binding. The dollar value uses the last pool
// price. Keep that estimate unavailable if its integer lost precision.
function ionTokenLine(label,amount,pool,symbol,cost=false) {
  const price = pool.price_e12;
  const value = Number.isSafeInteger(price) && price > 0
    ? (amount * BigInt(price) + (cost ? 999999999999n : 0n)) / 1000000000000n : null;
  return {label,usdAtomic:value,exact:true,detail:potDecimal(amount)+' '+symbol};
}

// ion_pool::fee_of rounds up once on the input of each filled leg.
function ionTradeFee(label,bps,input,pool,symbol) {
  const fee = (input * BigInt(bps) + 9999n) / 10000n;
  const rate = Math.floor(bps / 100) + '.' + String(bps % 100).padStart(2,'0') + '%';
  const title = label + ' (' + rate + ')';
  if (pool) return ionTokenLine(title,fee,pool,symbol,true);
  return {label:title,usdAtomic:fee,exact:true,detail:potDecimal(fee)+' USDm'};
}

async function _dappProviderCall(method, params, ctx) {
  const p = params || {};
  const site = ctx && ctx.site ? ctx.site : ''; // set only for a request a WEBSITE made through the connect door
  switch (method) {
    // Wallet-scoped reads (address / balance) are self-custodial: they come from THIS wallet's own keystore,
    // never a node route (the node must never vend "the wallet's address"). In Tauri that's the dapp_provider_*
    // command; outside Tauri walletCore() throws DESKTOP_ONLY — the same clean signal the Receive page uses —
    // so a framed app gets a structured "open the desktop app" reply, never a raw "Failed to fetch" on a route
    // the node was never meant to serve.
    case 'connect':
    case 'getAddress': return IN_TAURI ? _tauriInvoke('dapp_provider_connect') : walletCore('wallet_address');
    case 'listAddresses': {   // portfolio/balance aggregation asks for every subaddress; return the connected one in the expected shape
      const c = await (IN_TAURI ? _tauriInvoke('dapp_provider_connect') : walletCore('wallet_address'));
      const addr = c && (c.address || (Array.isArray(c.addresses) && c.addresses[0]));
      return { addresses: addr ? [{ address: addr, index: 0, is_main: true }] : [] };
    }
    case 'getBalance': return IN_TAURI ? _tauriInvoke('dapp_provider_balance') : walletCore('wallet_balance');
    // A FRESH receive address (the Receive page's rotation) for an app that files payments per address (USDm Pay
    // cards); consent-gated like getAddress.
    case 'newAddress': {
      // A website never learns an address by connecting: it asks, and its user decides here, knowing what an address gives away.
      if (site && !(await confirmCost({ title: site + ' asks for a receive address', confirmLabel: 'Share an address',
        lines: [{ label: 'Cost', usd: 0, detail: 'nothing is spent' }],
        warning: 'With an address the site can pay you, and it can recognise this address if it sees it again. Share one only if you asked the site to pay you.' }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
      if (site) return _tauriInvoke('web3_site_address', { origin: site }); // the core asks again, naming this site
      return IN_TAURI ? _tauriInvoke('dapp_provider_new_address') : walletCore('wallet_new_address');
    }
    // Staking reward claim — the wallet's own approval-gated claim (it states the paused reason while the stake
    // door is refused); never a node route.
    case 'claimStakeReward': {
      if (!(await confirmCost({ title: 'An app asks to harvest your stake reward', confirmLabel: 'Harvest', lines: [{ label: 'Network fee', usd: 0, detail: 'no USDm is spent' }],
        warning: 'Harvesting publishes a transaction from your staked notes; your principal stays staked. Only confirm if you started this in the app.' }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
      return IN_TAURI ? _tauriInvoke('wallet_claim_stake_reward') : walletCore('wallet_claim_stake_reward');
    }
    case 'getNetwork': return IN_TAURI ? _tauriInvoke('dapp_provider_network') : { network: state.net };
    case 'getHeight':  return IN_TAURI ? _tauriInvoke('dapp_provider_height')  : nodeRpc('/get_height');
    // A QR of PUBLIC data (an app's deposit address), drawn by the wallet's own encoder so no app loads a third-party
    // script from a clearnet CDN to draw one (hole scanner 2026-10-03: Ion Swap imported qrcode from esm.sh).
    case 'qrSvg':      return walletCore('wallet_qr_svg', { data: String((p && p.data) || '').slice(0, 1024) });
    case 'request':                      // generic chain-data read (blocks, tokens, pools, prices, swaps)
    case 'nodeRpc': {
      const path = p.path || '';
      // App-backend routes (/api,/v1,/rpc) → the node's sovereign server (:27752); everything else
      // (get_height, submit, wallet reads) → the tx-node (:27780). Both are the wallet's own node.
      if (/^\/(testnet\/|mainnet\/)?(api|v1|rpc)(\/|$|\?)/.test(path)) return sovApi(path, p.body || '');
      return IN_TAURI ? _tauriInvoke('dapp_provider_node_rpc', { path, body: p.body || '' }) : nodeRpc(path, p.body || null);
    }
    case 'daemonRpc': {   // the explorer SPA speaks Monero-style JSON-RPC; translate each method → the O(1) node's real endpoints
      const m = p.method, prm = p.params || {};
      if (m === 'get_info') return nodeRpc('/get_info');
      if (m === 'get_block_count') { const h = await nodeRpc('/get_height'); const n = h && (h.height != null ? h.height : h.count); return { count: Number(n || 0), status: 'OK' }; }
      // Block-body / tx methods (get_block, get_transactions, get_recent_blocks) ride the node's /json_rpc shim,
      // which serves recent DAG headers + tx blobs from live node state (history beyond the window lives in the indexer).
      const body = { jsonrpc: '2.0', id: '0', method: m, params: prm };
      return nodeRpc('/json_rpc', body);
    }
    case 'transfer':
    case 'signAndBroadcast': {
      return reviewAppPayment(p, site);
    }
    // ── LETTER — self-custodial private messaging. Seal/open run in THIS wallet (never the framed page); the
    // node only relays the opaque sealed blob mesh-wide. One identity for money AND messages (the wallet addr).
    // DEAD-WIRING FIX 2026-09-06: the non-Tauri arms named wallet_letter_* commands that are registered
    // NOWHERE in the core (phantom symbols). Behaviour is unchanged — walletCore throws DESKTOP_ONLY
    // before any invoke when !IN_TAURI — but a reference must resolve to a REAL registered command
    // (no-dead-buttons static standard), so both arms now name the same registered dapp_provider_* cmds.
    case 'letterAddress': return IN_TAURI ? _tauriInvoke('dapp_provider_letter_address') : walletCore('dapp_provider_letter_address');
    case 'letterSend':    return IN_TAURI ? _tauriInvoke('dapp_provider_letter_send', { to: p.to, msg: p.msg }) : walletCore('dapp_provider_letter_send', { to: p.to, msg: p.msg });
    case 'letterInbox':   return IN_TAURI ? _tauriInvoke('dapp_provider_letter_inbox') : walletCore('dapp_provider_letter_inbox');
    case 'letterHistory': return _tauriInvoke('dapp_provider_letter_history', { from: p.from || 0 }); // page the ON-CHAIN chat history (seed-restore walk)
    // ON-CHAIN @username / group-handle sign-up and the profile (display, bio, letter fee, picture), wallet-signed. Each is
    // a PAID directory entry: the chain keeps it on every node, so it is priced by its size. THIS wallet reads the chain's
    // price from its core and shows it in dollars in its own sheet before the app's request goes any further.
    case 'dirRegister': {
      const what = p.kindGroup ? 'group' : 'name';
      const shown = (p.kindGroup ? 'the group handle ' : '@') + String(p.key || '');
      const price = await walletCore('wallet_dir_price', { what, key: String(p.key || ''), display: p.display || '', topic: p.topic || '' });
      if (!(await confirmCost({ title: 'Publish ' + shown, confirmLabel: 'Publish',
        lines: [{ label: 'Chain fee to publish it', usd: Number(price.usd), cost: true, detail: 'paid once, for the space it takes on every node' }, { label: 'Network fee', usd: Number(price.network_fee_usd), cost: true }],
        warning: shown + ' is published to the chain for everyone to read and cannot be made private again. If it is already taken you are not charged; if someone else\'s claim for the same name lands in the same few seconds and wins, this fee is still spent. Only confirm if you started this in the app.' }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
      return _tauriInvoke('dapp_provider_dir_register', { kindGroup: !!p.kindGroup, key: p.key, display: p.display || '', topic: p.topic || '' });
    }
    case 'profileSet': {
      const feeMicro = Math.max(0, Math.round(Number(p.feeMicro) || 0));
      const avatar = p.avatar || '';
      // the same packing the core signs (bio, letter fee, picture), so the price shown is the price of what is published
      const topic = (p.bio || '') + '\u001f' + feeMicro + (avatar ? '\u001f' + avatar : '');
      const price = await walletCore('wallet_dir_price', { what: 'profile', key: '', display: p.display || '', topic });
      if (!(await confirmCost({ title: 'Publish your profile', confirmLabel: 'Publish',
        lines: [{ label: 'Chain fee to publish it', usd: Number(price.usd), cost: true, detail: (avatar ? 'with your picture: ' : '') + 'paid once, for the space it takes on every node' }, { label: 'Network fee', usd: Number(price.network_fee_usd), cost: true }],
        warning: 'Your name, bio' + (avatar ? ', picture' : '') + ' and letter fee are published to the chain for everyone to read and cannot be made private again. Only confirm if you started this in the app.' }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
      return _tauriInvoke('dapp_provider_profile_set', { display: p.display || '', bio: p.bio || '', feeMicro, avatar });
    }
    case 'profileGet':    return _tauriInvoke('dapp_provider_profile_get', { address: p.address }); // any address → its published profile (mesh-raced)
    case 'noteOwned':     return _tauriInvoke('dapp_provider_note_owned', { cm: p.cm });
    // ── IONSWAP — NATIVE ASSET SWAPS (user 2026-11-10). The app shows; THIS wallet prices, asks in its own sheet
    //    (every cost in dollars, drawn above the app, which can neither draw it nor press it) and acts through the same
    //    commands its own Buy / Sell page uses. Auto-OPSEC is the wallet's one setting: the app reads it, and turning it
    //    off goes through the wallet's own warning.
    case 'nativeAssets':
    case 'nativeSwap':
    case 'nativeProgress':
    case 'autoOpsec':
    case 'setAutoOpsec':  return _nativeSwapCall(method, p);
    // ── IONSWAP — TOKENS AND NFTs (2026-11-10): create one, name one from its creator's card, see what this wallet
    //    holds, send one. The app asks; THIS wallet prices the action in dollars in its own sheet and acts.
    case 'assets': {       // what this wallet holds in atomic units, each with the name its verified card gives it
      // a website's holdings answer rests on THAT site's own grant (the core checks it); an app in this wallet's own
      // browser rests on the app-wide consent
      const b = await (site ? _tauriInvoke('web3_site_balance', { origin: site }) : IN_TAURI ? _tauriInvoke('dapp_provider_balance') : walletCore('wallet_balance'));
      const atomic = (b && b.assets_atomic) || {};
      const cards = assetCards();
      const tags = Array.from(new Set(Object.keys(atomic).concat(Object.keys(cards))));
      // an asset no card names is named by the chain's own record, read from this wallet's own node by the tag its
      // notes carry (the creation wrote the record on every node), so a token or an NFT that simply arrives has its
      // name with no card handed over
      const onChain = {};
      await Promise.all(tags.map(async (t) => {
        const known = t === USDM_ASSET_TAG_HEX || (window.__ASSET_SYMBOLS || {})[t] || cards[String(t).toLowerCase()];
        // a card names a token but carries no chain id (a pool, a market and a page all ask by id), so a token whose card has
        // none is also read from the chain's record (user 2026-11-19: a token just created was missing from "Create a pool")
        const card = cards[String(t).toLowerCase()];
        if (!known || (card && card.kind !== 'nft' && !card.id)) onChain[t] = await chainAssetRecord(t);
      }));
      return { assets: tags.map((t) => {
        const c = cards[String(t).toLowerCase()] || onChain[t];
        const core = t === USDM_ASSET_TAG_HEX ? 'USDm' : (window.__ASSET_SYMBOLS || {})[t];
        return { tag: t, atomic: Number(atomic[t] || 0), symbol: core || (c && c.symbol) || null,
          name: core ? (core === 'USDm' ? 'MoneroUSD' : core) : ((c && c.name) || null),
          kind: core ? 'coin' : ((c && c.kind) || 'unknown'), card: (c && c.card) || null,
          id: (c && c.id) || (onChain[t] && onChain[t].id) || null, collection: (c && c.collection) || (onChain[t] && onChain[t].collection) || '', pool: (c && c.pool) || (onChain[t] && onChain[t].pool) || '',
          lock_unit: (c && c.lock_unit) || 0, unlock_secs: (c && c.unlock_secs) || 0 };
      }) };
    }
    case 'assetCard':     return rememberAssetCard(p.card);
    case 'createFee': {    // the chain's price for creating this symbol, from this wallet's own node
      const sym = String(p.symbol || '').replace(/[^A-Za-z0-9]/g, '').slice(0, 32);
      // `artBytes`: the size of the picture the creation will put on the chain (its kilobytes are part of the price)
      return sovApi('/api/tokens/create_fee?symbol=' + encodeURIComponent(sym) + '&kind=' + (p.kind === 'nft' ? 'nft' : 'token') + '&art_bytes=' + Math.max(0, Math.floor(Number(p.artBytes) || 0)));
    }
    case 'createToken': {
      const kind = p.kind === 'nft' ? 'nft' : 'token';
      const symbol = String(p.symbol || '').replace(/[^A-Za-z0-9]/g, '').slice(0, 32);
      const name = String(p.name || '').trim().slice(0, 128);
      if (!symbol || !name) throw new Error('A symbol and a name are needed. Nothing was created.');
      const whole = Math.floor(Number(p.supply));
      if (kind === 'token' && !(whole >= 1)) throw new Error('The supply must be at least 1. Nothing was created.');
      // the picture goes on the chain with the creation, so its size is part of the price the chain states
      const artBytes = Math.floor(String(p.artHex || '').length / 2);
      const q = await sovApi('/api/tokens/create_fee?symbol=' + encodeURIComponent(symbol) + '&kind=' + kind + '&art_bytes=' + artBytes);
      const price = Number(q && q.fee_atomic) / 1e8;
      if (!(price >= 0) || !isFinite(price)) throw new Error('Your node did not state the creation price. Nothing was created.');
      if (artBytes && q.art_max_bytes && artBytes > Number(q.art_max_bytes)) throw new Error('The picture must be at most ' + Math.floor(Number(q.art_max_bytes) / 1024) + ' KB to be kept on the chain. Nothing was created.');
      const collection = String(p.collection || '').trim().toLowerCase();
      if (!(await confirmCost({ title: 'An app asks to create ' + (kind === 'nft' ? 'the NFT ' : 'the token ') + symbol + ' ("' + name + '")', confirmLabel: 'Create',
        lines: [{ label: 'Creation price', usd: price, cost: true, detail: 'set by the chain; it goes into the chain\'s pools, not to the app' + (artBytes ? '. It includes keeping the ' + Math.ceil(artBytes / 1024) + ' KB picture on the chain' : '') },
          ...(collection ? [{ label: 'Filed under', usd: null, detail: 'your collection ' + collection }] : []),
          { label: kind === 'nft' ? 'You receive' : 'You receive the whole supply', usd: null, detail: kind === 'nft' ? 'one NFT, the only one there will ever be' : whole.toLocaleString() + ' ' + symbol + ', fixed for ever: nobody can create more' },
          feeLine()],
        warning: WARN_IRREVERSIBLE + ' The creation price is not refunded. Only confirm if you started this in the app.' }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
      // `artHex`: the asset's own picture. The core checks it, binds its digest into the asset, and returns a card that carries it.
      const made = await _tauriInvoke('dapp_provider_create_token', { params: { name, symbol, maxSupply: kind === 'nft' ? '1' : String(whole), decimals: 8, kind, logoDigestHex: p.logoDigestHex || undefined, artHex: p.artHex || undefined, collection: collection || undefined } });
      if (made && made.card) {
        try {
          const c = await rememberAssetCard(made.card);
          // the creator knows its token's chain id from the creation itself: kept beside the name, so the pools page and the
          // token's market find it at once, before the chain's record has reached this wallet's node
          const all = assetCards();
          if (c && all[c.tag] && /^[0-9a-f]{64}$/.test(String(made.asset_id || ''))) { all[c.tag].id = String(made.asset_id); try { localStorage.setItem(ASSET_CARDS_KEY, JSON.stringify(all)); } catch (_) { /* named for this session */ } }
        } catch (_) { /* created all the same; its card is in the reply */ }
      }
      trackPending('Creating ' + (kind === 'nft' ? 'the NFT ' : 'the token ') + symbol, chainCheck.assetHeld(made && made.asset_tag_hex), 'in your wallet');
      return made;
    }
    // The card (and so the tag) of an asset THIS wallet made or would make, from its facts and picture. Nothing is created.
    case 'cardFor':       return _tauriInvoke('dapp_provider_card_for', { params: { kind: p.kind === 'nft' ? 'nft' : 'token', symbol: String(p.symbol || ''), name: String(p.name || ''), artHex: p.artHex || undefined } });
    // ⭐ A WHOLE NFT COLLECTION WITH ONE APPROVAL. The wallet prices every NFT from the chain's own rule, shows the count
    //    and the total in dollars once, and then makes them one after another; the app reads `collectionProgress`.
    case 'createCollection': {
      const items = (Array.isArray(p.items) ? p.items : []).map((it) => ({
        symbol: String((it && it.symbol) || '').replace(/[^A-Za-z0-9]/g, '').slice(0, 32),
        name: String((it && it.name) || '').trim().slice(0, 128),
        artHex: String((it && it.artHex) || ''),
      }));
      if (!items.length || items.some((it) => !it.symbol || !it.name || !it.artHex)) throw new Error('Every NFT needs a symbol, a name and a picture. Nothing was created.');
      // the collection itself, when the app names one: its handle, title, words and cover go on the chain
      const handle = String(p.handle || '').trim().toLowerCase();
      const params = handle
        ? { items, handle, title: String(p.title || '').trim().slice(0, 64), text: String(p.text || '').trim().slice(0, 1024), coverHex: String(p.coverHex || '') }
        : { items };
      // ONE question to the wallet's own core: what this whole request will do and cost, from the chain's own price
      // functions (each picture's size, and the collection's entry when it is not on the chain yet). The job that runs
      // after the confirmation reads the same plan, so what is shown here is what is charged.
      const q = await _tauriInvoke('dapp_provider_collection_quote', { params });
      const nfts = Number(q && q.nft_price_atomic) / 1e8, col = Number(q && q.collection_price_atomic) / 1e8;
      if (!isFinite(nfts) || !isFinite(col)) throw new Error('Your wallet could not price this collection. Nothing was created.');
      const steps = items.length + (q.publish_collection ? 1 : 0);
      if (!(await confirmCost({ title: 'An app asks to create ' + items.length + ' NFT' + (items.length === 1 ? '' : 's') + (handle ? ' in the collection ' + handle : ''), confirmLabel: 'Create them',
        lines: [{ label: 'Creation price, ' + items.length + ' NFT' + (items.length === 1 ? '' : 's'), usd: nfts, cost: true, detail: 'set by the chain; it goes into the chain\'s pools, not to the app. It includes keeping ' + Math.ceil(Number(q.picture_bytes || 0) / 1024) + ' KB of pictures on the chain' },
          ...(q.publish_collection ? [{ label: 'Publishing the collection ' + handle, usd: col, cost: true, detail: 'its handle, title and cover, kept on the chain; the handle is yours from then on' }]
            : handle ? [{ label: 'Filed under', usd: null, detail: 'your collection ' + handle + ', already on the chain' }] : []),
          { label: 'You receive', usd: null, detail: items.length + ' NFT' + (items.length === 1 ? '' : 's') + ', each the only one of its kind, made one after another' },
          feeLine(steps)],
        warning: WARN_IRREVERSIBLE + ' The creation price is not refunded. Keep the wallet open until all of them are made; closing it makes no more and loses none. Only confirm if you started this in the app.' }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
      return _tauriInvoke('dapp_provider_create_collection', { params });
    }
    case 'collectionProgress': return _tauriInvoke('dapp_provider_collection_progress');
    case 'sendAsset': {
      const tag = String(p.asset || '').toLowerCase();
      const atomic = Math.max(0, Math.round(Number(p.atomic) || 0));
      if (!atomic || !p.to) throw new Error('An amount and a recipient are needed. Nothing was sent.');
      // `to: 'self'`: a note of exactly this size, cut by sending it to this wallet's own address (how an order's lot is
      // set aside). The wallet fills its own address in, so a page never needs to be told one.
      const toSelf = String(p.to).trim() === 'self';
      const to = toSelf ? String(((await walletCore('wallet_address')) || {}).address || '') : String(p.to).trim();
      if (!to) throw new Error('This wallet could not read its own address. Nothing was sent.');
      if (!(await confirmCost({ title: toSelf ? 'An app asks to set aside ' + assetAmountText(tag, atomic) + ' in this wallet' : 'An app asks you to send ' + assetAmountText(tag, atomic), confirmLabel: toSelf ? 'Set aside' : 'Send',
        lines: [{ label: toSelf ? 'You keep' : 'You send', usd: null, detail: assetAmountText(tag, atomic) + (toSelf ? ', as one note in this wallet' : ''), recipient:toSelf ? null : to }, feeLine()],
        warning: (toSelf ? 'Nothing leaves this wallet: the amount becomes one note of its own, ready to be listed.' : WARN_IRREVERSIBLE) + ' Only confirm if you started this in the app.' }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
      return _tauriInvoke('dapp_provider_send_asset', { to, assetTagHex: tag, atomic });
    }
    // The keyless SAT pools' PUBLISHED line and nothing else: one price per pair per batch and when the open batch
    // closes (the DeFi layer's closed list). Never depth, volume, an order or a fill.
    case 'nativePools': {
      const pools = [];
      await loadBridgeCoins(); // one keyless SAT pool per coin the bridge holds (the chain's one table)
      for (const coin of BRIDGE_COINS.map((c) => c.sym)) {
        try {
          const b = await walletCore('wallet_defi_book', { coin, quote_coin: 0, quote_sat: 0 });
          const h = await walletCore('wallet_defi_prices', { coin, range_secs: 86400 });
          pools.push({ coin, open: !!b.open, taking_orders: !!b.taking_orders, price_coin_per_sat: b.price_coin_per_sat,
            closes_in_blocks: b.closes_in_blocks, donation_sat: b.launch_donation_sat, points: (h && h.points) || [] });
        } catch (e) { pools.push({ coin, error: String((e && e.message) || e) }); }
      }
      return { pools };
    }
    // ── IONSWAP — the DEX surface. A framed page NEVER holds a key or builds a proof: it asks for a
    //    quote or a fill, and every proof is built in THIS wallet from notes this wallet owns.
    //    `swapQuote` is read-only (nothing is built or spent) so a page may poll it as the user types.
    case 'swapQuote': {
      const args = bookRequest(p);
      const q = await _tauriInvoke('dapp_provider_swap_quote',args);
      if (!confirmedWalletRead(q) || typeof q.liquidity !== 'boolean') throw Error('The book could not be read.');
      const {review, ...summary} = q;
      if (q.liquidity) {
        bookReview(args,'1',q);
        // Preserve the original numeric interface for safe integers only.
        const exact = n => Number.isSafeInteger(Number(n)) ? Number(n) : n;
        summary.total_in = exact(review.paid);
        summary.total_out = exact(review.received);
        summary.shortfall = exact(String(BigInt(args.budget)-BigInt(review.paid)));
      }
      return summary;
    }
    // ⛔ minOut IS THE USER'S FLOOR and the wallet re-checks it against a FRESHLY read book before
    //    building anything — a quote the page is showing may be seconds stale, and a plan that no longer
    //    clears the floor is REFUSED rather than filled at whatever the book now offers.
    // ⭐ §BR-12 F13 — A DSOL CONTRACT CALL FROM A LAUNCHPAD APP: the wallet shows the PUBLISHER FEE in dollars (the deployed
    //    manifest the app hands over) and the network fee BEFORE anything is paid. The core then verifies that manifest and
    //    the app's storage against the chain's contract-state root before it spends a note, so a false fee is refused by the
    //    node and nothing is paid: the user is never charged more than shown. Cancel tells the app the user declined. The call
    //    is proven by this wallet's own per-contract pseudonym and paid from this wallet's notes.
    case 'dsolCall': {
      const call = (p && p.call) || p;
      const feeAtomic = Math.max(0, Math.round(Number(call && call.manifest && call.manifest.publisher_fee_atomic) || 0));
      const cidShort = String((call && call.cid) || '').slice(0, 12);
      const what = call && call.entrypoint ? ' (' + String(call.entrypoint).slice(0, 32) + ')' : '';
      if (!(await confirmCost({ title: 'An app asks to call contract ' + cidShort + '…' + what, confirmLabel: 'Call',
        lines: [{ label: 'Publisher fee (set by the contract\'s publisher)', usd: feeAtomic / 1e8, cost: true }, feeLine()],
        warning: WARN_IRREVERSIBLE + ' The publisher fee is paid only if the chain accepts the call, and the wallet checks the fee against the chain before paying. Only confirm if you started this in the app.' }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
      return _tauriInvoke('dapp_provider_dsol_call', { call });
    }
    case 'swapExecute': {
      const args = bookRequest(p), minOut = String(ionUnits(p.minOut));
      if (minOut === '0') throw Error('A positive minimum is required. Nothing was sent.');
      const q = await _tauriInvoke('dapp_provider_swap_quote',args);
      const lines = bookReview(args,minOut,q);
      if (!(await confirmCost({trade:true,title:'An app asks to swap',confirmLabel:'Swap',lines,
        warning:q.rungs === 1 ? 'This order can fill only for the full amount shown. An executed swap cannot be undone.' :
          'The totals assume all '+q.rungs+' orders fill. Each order can fill separately for the amounts listed below. An executed swap cannot be undone.'})))
        throw Error('USER_DECLINED: the user cancelled in the wallet');
      const {assetAHex,assetBHex,budget,fromLevel,span} = args;
      return _tauriInvoke('dapp_provider_swap_execute',{assetAHex,assetBHex,budget,fromLevel,span,minOut,review:q.review});
    }
    // ── IONSWAP POOLS — pools people make. `ionPools` and `ionPool` read what every node publishes for a pool (its two
    //    balances, its share count, its price). `ionPosition` is THIS wallet's own notes, so the bridge answers it only
    //    under the site's "balances" grant. An order (add, remove, buy, sell) is shown here in dollars first; the core then
    //    asks this device's own approval and only then proves and sends. A page never holds a key or builds a proof.
    //    TWO-PARTY-REVIEWED: a handler of the wallet's page, not a test. What crosses a boundary here (a site's page to
    //    this wallet, this wallet to its node, that node to the other nodes) is exercised with the real wallet and
    //    real nodes by scratchpad/net/pool.py (an order placed on one node, held and paid on the others) and
    //    web3_connect.py (a site in an ordinary browser reaching these methods through the wallet's door).
    case 'ionPools':      return _tauriInvoke('dapp_provider_ion_pools', { q: String(p.q || '').slice(0, 64), skip: Math.max(0, Math.floor(Number(p.skip) || 0)), max: Math.max(1, Math.min(100, Math.floor(Number(p.max) || 50))) });
    case 'ionPool':       return _tauriInvoke('dapp_provider_ion_pool', { token: String(p.token || '').toLowerCase() });
    case 'ionPosition':   return _tauriInvoke('dapp_provider_ion_position', { token: String(p.token || '').toLowerCase() });
    // the pool orders this run of the wallet sent and what each was paid: this wallet's own notes (the "balances" grant)
    case 'ionOrders':     return readIonOrders();
    case 'ionAdd':
    case 'ionRemove':
    case 'ionRemoveLocked':
    case 'ionLock':
    case 'ionUnlock':
    case 'ionBuy':
    case 'ionLaunch':
    case 'ionClaim':
    case 'ionSell': {
      // the wallet's OWN Earn page (`ctx.own`) asks in the first person; a website's request says it is an app's, and adds its warning
      const own = !!(ctx && ctx.own);
      const T = (t) => (own ? t.charAt(0).toUpperCase() + t.slice(1) : 'An app asks to ' + t);
      const token = String(p.token || '').toLowerCase();
      // whole atomic units, exactly (a page sends decimal strings; a number this wide is never rounded through a float)
      const units = ionUnits;
      // handed to the core as decimal text and parsed there, exactly (a token's supply passes what a JavaScript number holds)
      const fits = (b) => { if (b > 18446744073709551615n) throw new Error('That amount is too large. Nothing was sent.'); return b.toString(); };
      // the pool's own words, read from this wallet's node (never from the page): the token's symbol and the pool's price
      const seen = await _tauriInvoke('dapp_provider_ion_pool', { token });
      const pool = (seen && seen.pool) || {};
      const sym = String(pool.symbol || (seen && seen.asset && seen.asset.symbol) || '').replace(/[^A-Za-z0-9]/g, '').slice(0, 32) || ('token ' + token.slice(0, 6) + '…');
      const tokText = (b) => potDecimal(b) + ' ' + sym;
      const ONLY = ' Only confirm if you started this in the app.';
      if (method === 'ionAdd') {
        const x = units(p.tokenAtomic), y = units(p.usdmAtomic);
        if (x <= 0n || y <= 0n) throw new Error('Adding liquidity brings both assets. Nothing was sent.');
        if (own || seen?.found) ionReviewedPool(seen,token);
        if (own && lpAmounts(pool,potDecimal(y)).tokenAtomic !== String(x))
          throw Error('The pool price changed. Refresh the pool before adding liquidity.');
        const read = await _tauriInvoke('dapp_provider_ion_position',{token,addToken:fits(x),addUsdm:fits(y)});
        const q = read?.add_quote, parts = q?.parts, fee = ionOrderFee(q);
        if (!confirmedWalletRead(read) || !confirmedWalletRead(q) || q.token !== token ||
            q.token_atomic !== String(x) || q.usdm_atomic !== String(y) || BigInt(parts) > x ||
            BigInt(parts) > y || !bondUnits(String(y + fee.usdAtomic))) {
          throw Error('Cannot confirm these pool amounts and fees. Nothing was sent.');
        }
        if (!(await confirmCost({ trade:true, title: T('add liquidity to the ' + sym + ' pool'), confirmLabel: 'Add liquidity',
          lines: [{ label:'You add', usdAtomic:y, exact:true, detail:potDecimal(y)+' USDm' },
            ionTokenLine('You add',x,pool,sym,true),
            { label:'Total USDm including fees', usdAtomic:y+fee.usdAtomic, exact:true, detail:potDecimal(y+fee.usdAtomic)+' USDm' },
            fee],
          warning: 'This cannot be undone. You receive shares when your orders settle. Orders can settle separately. The mix of ' + sym + ' and USDm can change with the pool price. Excess amounts are returned.' + (own ? '' : ONLY) }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
        if (own) ctx.submitting?.(parts);
        return _tauriInvoke('dapp_provider_ion_order', { kind: 2, token, x: fits(x), y: fits(y), shares: '0', minOut: '0', parts });
      }
      if (method === 'ionClaim') {
        ionReviewedPool(seen,token);
        const owedX = units(pool.creator_owed_token_atomic), owedY = units(pool.creator_owed_usdm_atomic);
        if (!owedX && !owedY) throw new Error('This pool holds no creator fees to collect right now. Nothing was sent.');
        const fee = units(seen.claim_cost?.fee_atomic), returned = units(seen.claim_cost?.return_atomic);
        if (!returned || String(fee) !== String(paymentUnits(String(NETWORK_FEE_USD))) ||
            !bondUnits(String(fee + returned)) || !bondUnits(String(owedY + returned))) {
          throw Error('Cannot verify the claim cost or payout. Nothing was sent.');
        }
        const back = potDecimal(returned) + ' USDm returned';
        if (!(await confirmCost({ trade: true, title: T('collect your creator fees from the ' + sym + ' pool'), confirmLabel: 'Collect fees',
          lines: [{ label: 'Total debit now', usdAtomic: fee + returned, exact: true, detail: back + ' at settlement' },
            { label: 'Estimated payout', usdAtomic: owedY + returned, exact: true, detail: potDecimal(owedY) + ' USDm in fees + ' + back },
            ionTokenLine('Estimated token fees',owedX,pool,sym),
            { label: 'Network fee (included)', usdAtomic: fee, exact: true }],
          warning: 'This cannot be undone. Earnings can change before settlement. If another claim collects the fees first, you still pay the network fee.' + (own ? '' : ONLY) }))) throw new Error('USER_DECLINED: the user cancelled collecting the fees.');
        return _tauriInvoke('dapp_provider_ion_claim', { token });
      }
      if (method === 'ionLaunch') {
        const x = units(p.tokenAtomic);
        if (x <= 0n) throw new Error('A launch puts tokens on the curve. Nothing was sent.');
        if (seen && seen.found) throw new Error('This token already has a pool or a curve. Nothing was sent.');
        if (!(await confirmCost({ trade:true, title: T('put ' + sym + ' on a launch curve'), confirmLabel: 'Launch for good',
          lines: [{ label: 'You put on the curve', usd: null, cost: true, detail: tokText(x) },
            { label: 'You receive', usd: null, detail: 'nothing now. As the creator you earn part of every trade\'s fee' },
            ionCreatorLine(seen),
            feeLine()],
          warning: 'These ' + sym + ' do not come back to you. Buyers buy them along the curve, and what buyers pay becomes the pool\'s permanent liquidity: nobody, you included, can ever take it out. This cannot be undone.' + (own ? '' : ONLY) }))) throw new Error('USER_DECLINED: the user cancelled the launch.');
        return _tauriInvoke('dapp_provider_ion_order', { kind: 4, token, x: fits(x), y: '0', shares: '0', minOut: '0' });
      }
      // ⭐ LIQUIDITY LOCKS (spec §14; user 2026-11-29 "a custom amount of time locked that can be any time"). A lock unit is one
      // minute of the chain clock (the chain's own grid, `ion_pool_tx::lock_unit_of`); the sheet states that moment in words, read
      // from the unit itself, never from the page's text.
      const unit = v => {
        const w = typeof v === 'string' && /^(0|[1-9][0-9]{0,9})$/.test(v) ? Number(v) : v;
        if (!Number.isSafeInteger(w) || w < 0 || w > 4294967295) throw Error('Invalid lock time. Nothing was sent.');
        return w;
      };
      const unitDate = (u) => new Date(u * 60000).toLocaleString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }) + ' UTC';
      const LOCK_UNITS_MAX = 4 * 365 * 24 * 60; // four years of minutes (ion_pool_tx::ION_LOCK_UNITS_MAX)
      if (['ionLock','ionUnlock','ionRemoveLocked','ionRemove'].includes(method)) {
        ionReviewedPool(seen,token);
        const locking = method === 'ionLock', unlocking = method === 'ionUnlock';
        const plain = method === 'ionRemove';
        const from = plain ? 0 : unit(locking ? (p.fromUnit ?? 0) : p.unit);
        const until = locking ? unit(p.untilUnit) : 0;
        if (!plain) {
          const now = unit(pool.lock?.now_unit);
          if (locking && (until <= now || until <= from || until > now + LOCK_UNITS_MAX))
            throw Error('Choose a later lock date within four years. Nothing was sent.');
          if (!locking && (!from || now < from)) throw Error('These shares are unavailable until ' + unitDate(from) + '. Nothing was sent.');
        }
        const requested = units(p.shares);
        // Resolve "all" locally. The website never receives this wallet read.
        const value = locking || unlocking;
        const reserves = [pool.token_atomic,pool.usdm_atomic,pool.shares,pool.locked_shares];
        if (!value && (pool.kind!=='pool' || !reserves.every(n=>typeof n==='string' && bondUnits(n))))
          throw Error('Cannot verify the pool reserves. Nothing was sent.');
        const read = await _tauriInvoke('dapp_provider_ion_position',{token,quoteShares:String(requested),lockFrom:from,
          ...(!value ? {removalPool:reserves} : {})});
        const q = read?.share_quote, parts = q?.parts;
        const qty = units(q?.shares), fee = ionOrderFee(q);
        const total = units(pool.shares);
        if (!confirmedWalletRead(read) || !confirmedWalletRead(q) || q.token !== token || q.unit !== from ||
            !qty || qty > total || (requested && qty !== requested) || BigInt(parts) > qty) {
          throw Error('Cannot confirm the shares and network fee. Nothing was sent.');
        }
        // Locks keep the whole position. Withdrawals each round down at
        // their own remaining reserves. The native quote uses the ledger
        // rule on the wallet's actual notes without exposing them here.
        let x = units(pool.token_atomic) * qty / total, y = units(pool.usdm_atomic) * qty / total;
        if (!value) {
          const out=q.removal;
          // Each division loses less than a unit. The retained fraction
          // belongs to the remaining shares, so the aggregate never grows.
          const within=(n,whole)=>typeof n==='string' && bondUnits(n) &&
            BigInt(n)<=whole && whole-BigInt(n)<BigInt(parts);
          if (!confirmedWalletRead(out) || !Array.isArray(out.reserves) || out.reserves.length!==reserves.length ||
              !reserves.every((n,i)=>out.reserves[i]===n) || qty+BigInt(pool.locked_shares)>total ||
              !within(out.token_atomic,x) || !within(out.usdm_atomic,y))
            throw Error('Cannot verify the estimated withdrawal. Review the pool again.');
          x=BigInt(out.token_atomic);
          y=BigInt(out.usdm_atomic);
        }
        const title = locking ? 'LOCK your liquidity in the ' : unlocking ? 'unlock your liquidity in the ' :
          plain ? 'take your liquidity out of the ' : 'take your unlocked liquidity out of the ';
        const lines = [
          {label:locking?'You lock':unlocking?'You unlock':'You hand back',detail:potDecimal(qty)+' shares'},
          {label:value?'USDm in pool (estimated)':'Estimated payout',usdAtomic:y,exact:true,detail:potDecimal(y)+' USDm'},
          ionTokenLine(value?'Tokens in pool (estimated)':'Estimated payout',x,pool,sym)
        ];
        if (from) lines.push({label:'Locked until',detail:unitDate(from)});
        if (locking) lines.push({label:'Unlocks on',detail:unitDate(until)});
        const creator = ionCreatorLine(seen,parts);
        lines.push(creator,fee);
        const warning = locking ? 'Nobody can withdraw the locked shares until the date shown. A lock can only be extended. The locked quantity and date are public.' :
          unlocking ? 'Your shares stay in the pool and continue earning fees.' :
          'Both assets return to this wallet. Amounts depend on the pool when each order settles.';
        if (!(await confirmCost({trade:true,title:T(title+sym+' pool'),lines,
            confirmLabel:locking?'Lock shares':unlocking?'Unlock':'Remove liquidity',
            warning:'This cannot be undone. '+warning+(parts>1?' Orders can settle separately. Only submitted orders incur a fee.':'')+(own?'':ONLY)})))
          throw Error('USER_DECLINED: the user cancelled in the wallet');
        const args = {token,shares:String(qty),parts};
        if (locking) return _tauriInvoke('dapp_provider_ion_lock',{...args,fromUnit:from,untilUnit:until});
        if (unlocking) return _tauriInvoke('dapp_provider_ion_unlock',{...args,unit:from});
        if (plain) {
          if (own) ctx.submitting?.(parts,creator.unit);
          return _tauriInvoke('dapp_provider_ion_remove',args);
        }
        return _tauriInvoke('dapp_provider_ion_remove_locked',{...args,unit:from});
      }
      const least = units(p.minOut);
      if (method === 'ionBuy') {
        const y = units(p.usdmAtomic);
        if (y <= 0n) throw new Error('Enter what you pay. Nothing was sent.');
        const rate = ionTradeRate(seen,token);
        if (!(await confirmCost({ title: 'An app asks to buy ' + sym + ' from its pool', confirmLabel: 'Buy', trade:true,
          lines: [{ label: 'You pay', usdAtomic:y, exact:true, detail:potDecimal(y)+' USDm' },
            ionTokenLine('You receive (at least)',least,pool,sym),
            ionTradeFee('Pool fee included',rate,y),
            feeLine()],
          warning: WARN_IRREVERSIBLE + ' If the block\'s price would give you less than the amount shown, your whole payment comes back instead.' + ONLY }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
        return _tauriInvoke('dapp_provider_ion_order', { kind: 0, token, x: '0', y: fits(y), shares: '0', minOut: fits(least) });
      }
      const x = units(p.tokenAtomic);
      if (x <= 0n) throw new Error('Enter what you sell. Nothing was sent.');
      const rate = ionTradeRate(seen,token);
      if (!(await confirmCost({ title: 'An app asks to sell ' + sym + ' into its pool', confirmLabel: 'Sell', trade:true,
        lines: [ionTokenLine('You sell',x,pool,sym,true),
          { label: 'You receive (at least)', usdAtomic:least,exact:true,detail:potDecimal(least)+' USDm' },
          ionTradeFee('Pool fee included',rate,x,pool,sym),
          ionCreatorLine(seen),
          feeLine()],
        warning: WARN_IRREVERSIBLE + ' If the block\'s price would give you less than the amount shown, everything you sold comes back instead.' + ONLY }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
      return _tauriInvoke('dapp_provider_ion_order', { kind: 1, token, x: fits(x), y: '0', shares: '0', minOut: fits(least) });
    }
    // ── A SWAP OF ONE TOKEN FOR ANOTHER, IN ONE ORDER: the sale's USDm is spent by the chain itself in the second
    //    token's pool. Both pools' words are read from this wallet's own node (never from the page), and the sheet
    //    shows both floors: the least of the second token, and the least USDm the person is left with if the second
    //    pool cannot give that.
    case 'ionSwap': {
      const from = String(p.from || '').toLowerCase(), to = String(p.to || '').toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(from) || !/^[0-9a-f]{64}$/.test(to) || from === to) throw new Error('A swap names two different tokens. Nothing was sent.');
      const x = ionUnits(p.tokenAtomic), leastUsdm = ionUnits(p.minUsdm), least = ionUnits(p.minOut);
      const [seenA, seenB] = [await _tauriInvoke('dapp_provider_ion_pool', { token: from }), await _tauriInvoke('dapp_provider_ion_pool', { token: to })];
      if (!(seenA && seenA.found)) throw new Error('The token you are selling has no pool yet. Nothing was sent.');
      if (!(seenB && seenB.found)) throw new Error('The token you want has no pool yet. Nothing was sent.');
      const word = (seen, id) => String((seen.pool && seen.pool.symbol) || '').replace(/[^A-Za-z0-9]/g, '').slice(0, 32) || ('token ' + id.slice(0, 6) + '…');
      const [symA, symB] = [word(seenA, from), word(seenB, to)];
      if (x <= 0n) throw new Error('Enter what you sell. Nothing was sent.');
      if (leastUsdm <= 0n || least <= 0n) throw new Error('A swap states the least it accepts on each leg. Nothing was sent.');
      const rateA = ionTradeRate(seenA,from), rateB = ionTradeRate(seenB,to);
      if (!(await confirmCost({ title: 'An app asks to swap ' + symA + ' for ' + symB, confirmLabel: 'Swap', trade:true,
        lines: [ionTokenLine('You sell',x,seenA.pool,symA,true),
          ionTokenLine('You receive (at least)',least,seenB.pool,symB),
          { label: 'If the second pool cannot fill, at least', usdAtomic:leastUsdm,exact:true,detail:potDecimal(leastUsdm)+' USDm instead' },
          ionTradeFee('First pool fee included',rateA,x,seenA.pool,symA),
          { ...ionTradeFee('Second pool fee at the USDm minimum',rateB,leastUsdm),
            detail:'Included if filled. The fee can be higher if the first pool pays more USDm.' },
          ionCreatorLine(seenA),
          feeLine()],
        warning: WARN_IRREVERSIBLE + ' The swap runs through two pools, one block after the other, each at its pool\'s one price for that block. If the first pool would give less USDm than shown, everything you sold comes back. If the second pool would give less ' + symB + ' than shown, you receive the USDm instead. Only confirm if you started this in the app.' }))) throw new Error('USER_DECLINED: the user cancelled in the wallet');
      return _tauriInvoke('dapp_provider_ion_swap', { from, to, x: String(x), minUsdm: String(leastUsdm), minOut: String(least) });
    }
    // What an LP position would COST, per asset, before they commit to it. Read-only.
    // ⭐ DEPTH — what a user calls "the pool": everyone's resting orders counted per price level. Every
    //    order is one lot, so count IS depth and counting discloses no size. Never who, never balances.
    case 'bookDepth':     return _tauriInvoke('dapp_provider_book_depth', {
                            assetAHex: p.assetA, assetBHex: p.assetB,
                            fromLevel: p.fromLevel != null ? Number(p.fromLevel) : null,
                            span: p.span != null ? Number(p.span) : null });
    // ⭐ POST an LP ladder: every rung is an authorisation over a note that STAYS in this wallet —
    //    nothing is transferred, so there is no moment where funds have left but the position does not
    //    yet exist. A partial ladder is reported as partial, never rounded up to success.
    // ⭐ ONE limit order, one side. `give`/`get` are the two assets; a bid and an ask are the same
    //    primitive with the assets exchanged. Nothing is transferred — the order is an authorisation
    //    over a note this wallet already holds. NOT the ladder, which always posts both sides.
    case 'orderPost': {
      const giveHex = String(p.give || '').toLowerCase(), getHex = String(p.get || '').toLowerCase();
      if (![giveHex, getHex].every(tag => /^[0-9a-f]{48}$/.test(tag)) || giveHex === getHex)
        throw Error('Choose two different assets. Nothing was posted.');
      const requested = [p.lot, p.pay, p.expires].map(v => String(ionUnits(v)));
      if (requested.includes('0')) throw Error('A positive amount, price and expiry are required.');
      const [lot, pay, expiresAtHeight] = requested;
      const q = await _tauriInvoke('dapp_provider_order_terms', {giveHex, getHex, lot, pay, expiresAtHeight});
      if (!confirmedWalletRead(q) || q.give !== giveHex || q.get !== getHex ||
          !Array.isArray(q.input) || q.input.length !== 3 || !requested.every((v,i) => v === q.input[i]) ||
          ![q.lot, q.pay, q.expires].every(n => bondUnits(n) && n !== '0') ||
          BigInt(q.lot) > BigInt(lot) || BigInt(q.pay) > BigInt(pay) || BigInt(q.expires) < BigInt(expiresAtHeight))
        throw Error('Cannot verify the order terms. Nothing was posted.');
      if (!(await confirmCost({
        trade: true, title: 'An app asks to post an order', confirmLabel: 'Post order',
        lines: [bookLeg('You offer', giveHex, q.lot), bookLeg('You request', getHex, q.pay),
          {label:'Expires', detail:'Block ' + q.expires}, {label:'Posting fee', usd:0}],
        warning: 'The order book rounds amounts down and expiry up. Posting authorizes a future trade at the terms shown. A fill is not guaranteed. An executed trade cannot be undone.'
      }))) throw Error('Order cancelled. Nothing was posted.');
      return _tauriInvoke('dapp_provider_order_post', {
        giveHex, getHex, lot: q.lot, pay: q.pay, expiresAtHeight: q.expires
      });
    }
    case 'ladderPost':    return _tauriInvoke('dapp_provider_ladder_post', {
                            baseHex: p.base, quoteHex: p.quote,
                            lot: Number(p.lot) || 0,
                            midPricePerLot: Number(p.mid) || 0,
                            step: Number(p.step) || 0,
                            rungs: Number(p.rungs) || 0,
                            expiresAtHeight: Number(p.expires) || 0 });
    case 'ladderCancelTargets': return _tauriInvoke('dapp_provider_ladder_cancel_targets', {
                            baseHex: p.base, quoteHex: p.quote,
                            lot: Number(p.lot) || 0,
                            midPricePerLot: Number(p.mid) || 0,
                            step: Number(p.step) || 0,
                            rungs: Number(p.rungs) || 0,
                            expiresAtHeight: Number(p.expires) || 0 });
    case 'ladderPreview': return _tauriInvoke('dapp_provider_ladder_preview', {
                            baseHex: p.base, quoteHex: p.quote,
                            lot: Number(p.lot) || 0,
                            midPricePerLot: Number(p.mid) || 0,
                            step: Number(p.step) || 0,
                            rungs: Number(p.rungs) || 0,
                            expiresAtHeight: Number(p.expires) || 0 }); // DM-fee gate: does MY wallet own the note with this cm, and how much
    default: throw new Error('unsupported provider method: ' + method);
  }
}
// ── IonSwap's native swaps, answered by the wallet (see the `nativeAssets` cases above) ─────────────────────────────
// The coins the bridge holds on their own chains, and the two this chain mints. `chain` says what an outside observer
// of that coin's own chain can see: everything (public), nothing of amounts or owners (shielded), nothing at all (private).
// WHICH coins the bridge holds is the chain's one table, handed over by the core (`wallet_bridge_coins`): this file keeps
// no coin list of its own, so a coin the bridge gains is here the day its row is. The two this chain mints are its own.
const OWN_ASSETS = [
  { sym: 'USDm', name: 'MoneroUSD', chain: 'private', decimals: 8 },
  { sym: 'SAT', name: 'SAT', chain: 'private', decimals: 8 },
];
let BRIDGE_COINS = [];
let NATIVE_ASSETS = OWN_ASSETS;
async function loadBridgeCoins() {
  if (BRIDGE_COINS.length) return;
  const r = await walletCore('wallet_bridge_coins');
  if (!r || !Array.isArray(r.coins) || !r.coins.length) throw new Error('the wallet did not list the coins the bridge holds');
  BRIDGE_COINS = r.coins;
  NATIVE_ASSETS = BRIDGE_COINS.concat(OWN_ASSETS);
}
// How each pair is traded: `coin` = one action here (deposit one coin, the other is paid out); `add` / `cashout` = one leg
// of the same bridge; `wallet` = the sealed-batch SAT market, placed on the wallet's own Buy / Sell page.
function coinSwapTarget(asset) {
  // Only the existing two-leg command supports these two destination kinds.
  const other = {vault:'subaddress',subaddress:'vault'}[reserveCoin(asset)?.usdm_destination];
  return other && BRIDGE_COINS.find(c=>reserveCoin(c.sym)?.usdm_destination===other && c.usdm_cashout===true);
}
function _nativeRoute(from, to) {
  const coin = (s) => BRIDGE_COINS.some((c) => c.sym === s);
  if (coin(to) && coinSwapTarget(from)?.sym === to) return { kind: 'coin', fee_pct: 0.20, legs: [from, 'USDm', to] };
  if (reserveCoin(from) && to === 'USDm') return { kind: 'add', fee_pct: 0.10, legs: [from, 'USDm'] };
  if (from === 'USDm' && reserveCoin(to)?.usdm_cashout === true) return { kind: 'cashout', fee_pct: 0.10, legs: ['USDm', to] };
  if ((to === 'SAT' && hasSatPool(satCoinRow(from))) || (from === 'SAT' && hasSatPool(satCoinRow(to)))) {
    return { kind: 'wallet', fee_pct: null, legs: [from, to] };
  }
  return null;
}
async function _nativeSwapCall(method, p) {
  // A coin's dollar price is the CHAIN'S PRICE MARK, read from this wallet's own node (`wallet_asset_price`): the
  // bond-weighted median its validators signed for the epoch, the number a deposit is minted at. Never a company feed.
  // SAT has no mark of its own: its dollar figure is its last batch's price in Bitcoin times the chain's Bitcoin mark.
  const priced = async (sym) => {
    if (sym === 'USDm') return { usd: 1 };
    try {
      if (sym === 'SAT') {
        const [b, btc] = [await walletCore('wallet_defi_book', { coin: 'BTC', quote_coin: 0, quote_sat: 0 }), await priced('BTC')];
        const per = Number(b && b.price_coin_per_sat);
        return per > 0 && btc.usd ? { usd: per * btc.usd, price_source: 'its last batch, in Bitcoin' } : { usd: null };
      }
      const p = await walletCore('wallet_asset_price', { asset: sym });
      const m = /epoch (\d+)/.exec(String((p && p.source) || ''));
      const epoch = p && p.epoch != null ? Number(p.epoch) : m ? Number(m[1]) : null;
      return { usd: Number(p && p.usd) || null, price_source: 'chain price mark', price_epoch: epoch };
    } catch (_) { return { usd: null }; }
  };
  await loadBridgeCoins();
  if (method === 'autoOpsec') { await refreshAutoOpsec(); return { on: state.autoOpsec }; }
  if (method === 'setAutoOpsec') {
    // ON needs no question; OFF passes the wallet's one warning (the same sheet Settings shows)
    if (!!p.on !== state.autoOpsec) await toggleAutoOpsec();
    return { on: state.autoOpsec };
  }
  if (method === 'nativeAssets') {
    await refreshAutoOpsec();
    const assets = [];
    for (const a of NATIVE_ASSETS) assets.push(Object.assign(await priced(a.sym), a));
    const routes = [];
    for (const a of NATIVE_ASSETS) for (const b of NATIVE_ASSETS) { const r = _nativeRoute(a.sym, b.sym); if (r) routes.push(Object.assign({ from: a.sym, to: b.sym }, r)); }
    return { assets, routes, auto_opsec: state.autoOpsec, network: state.net };
  }
  if (method === 'nativeProgress') {
    const safe = async (cmd, args) => { try { return await walletCore(cmd, args); } catch (e) { return { error: String((e && e.message) || e) }; } };
    return {
      swaps: await safe('wallet_swap_history'),
      cash: await safe('wallet_cash_out_progress', { fast_now: null }),
      sat: await safe('wallet_defi_progress'),
      mix: await safe('wallet_mix_progress'),
      auto_opsec: state.autoOpsec,
    };
  }
  // nativeSwap { from, to, usd, payoutTo }
  const from = String(p.from || ''), to = String(p.to || '');
  const route = _nativeRoute(from, to);
  if (!route) throw new Error('that pair is not traded');
  const usd = Number(p.usd);
  if (!(usd > 0)) throw new Error('enter an amount above 0');
  const payout = String(p.payoutTo || '').trim();
  const revision = _paymentRevision, net = state.net, view = state.view;
  await refreshAutoOpsec();
  const opsec = state.autoOpsec;
  if (route.kind === 'wallet') {
    // the SAT market is a sealed batch with a maximum price the buyer picks: that choice is made on the wallet's own page
    switchView('buy');
    return { kind: 'wallet_page', note: 'SAT trades are placed on the wallet\'s Buy / Sell page: it is open now.' };
  }
  if (route.kind === 'cashout') {
    if (!paymentUnits(String(p.usd))) throw Error('Enter a positive amount with up to eight decimal places.');
    const form = {amount:usd, asset:to, payout, outside:!!payout, fast:!opsec, revision, net, view};
    const current = () => revision === _paymentRevision && state.net === net && state.view === view &&
      state.autoOpsec === opsec && !state.openingWallet;
    const quote = await cashOutQuote(form);
    if (!current()) throw Error('The cash-out changed. Review it again.');
    if (!(await reviewCashOut(form,quote))) return {kind:'declined'};
    if (!current()) throw Error('The cash-out changed. Review it again.');
    const plan = await submitCashOut(form, quote);
    if (!current()) throw Error('The wallet changed. Check your plans before trying again.');
    return {kind:'cashout', plan};
  }
  if (route.kind === 'coin' || route.kind === 'add') {
    const selection = {asset:from, payout, privateDeposit:opsec, typed:usd, raw:String(p.usd), usdMode:true};
    const current = () => {
      if (revision !== _paymentRevision || net !== state.net || view !== state.view ||
          opsec !== state.autoOpsec || state.openingWallet) throw Error('The wallet changed. Check your orders.');
    };
    current();
    const quote = await buyAmounts(selection);
    current();
    if (route.kind === 'coin') return doCoinSwap(selection, quote, null, current);
    if (reserveCoin(from)?.deposit_opsec === 'entry_mix' && opsec) return doPrivateBtcDeposit(quote.cryptoAmt,quote.price,null,current);
    return reviewedCashDeposit(selection,quote,null,current);
  }
  throw Error('This swap route is unavailable.');
}
// Announce presence to a freshly-loaded framed app so it installs its window.monerousd
// shim and points its backend at the wallet bridge (→ node), not its serving origin (VPS).
function _dappSayHello(frame) {
  if (!frame) return;
  let origin = '*';
  try { origin = new URL(frame.getAttribute('src')).origin; } catch (e) { console.debug('[dapp-bridge] hello origin', e); }
  try { frame.contentWindow.postMessage({ type: 'monerousd:hello', provider: 'wallet-bridge', network: state.net }, origin); }
  catch (e) { console.debug('[dapp-bridge] hello failed', e); }
}
// ── Letter unread badge — the launchpad tile's red circle. The wallet polls ITS OWN inbox (self-custodial
// keys, local node) every few seconds; letters not yet seen in this session light the badge. Opening the
// Letter tile marks the current inbox seen. Session-memory only — no store, no growth axis.
const _letterSeen = new Set();
let _letterUnread = 0;
function _paintLetterBadge() {
  document.querySelectorAll('[data-app-badge="letter"]').forEach((el) => {
    if (_letterUnread > 0) { el.textContent = _letterUnread > 9 ? '9+' : String(_letterUnread); el.style.display = 'flex'; }
    else { el.style.display = 'none'; }
  });
}
function _letterKey(m) { return (m && (m.from || '') + '|' + (m.msg || '')); }
function _letterMarkAllSeen(msgs) { (msgs || []).forEach((m) => _letterSeen.add(_letterKey(m))); _letterUnread = 0; _paintLetterBadge(); }
async function _pollLetterUnread() {
  try {
    if (!IN_TAURI) return;
    // DB-373: the wallet's OWN window reads its own inbox (main-window-only command); the bridge read is for apps and
    // asks the user's session consent.
    const r = await _tauriInvoke('wallet_letter_inbox');
    const msgs = (r && r.messages) || [];
    const letterOpen = !!(_dapp.url && _dapp.url.indexOf('letter') >= 0);
    if (letterOpen) { _letterMarkAllSeen(msgs); return; }
    let n = 0;
    for (const m of msgs) { if (!_letterSeen.has(_letterKey(m))) n++; }
    _letterUnread = n; _paintLetterBadge();
  } catch (e) { void e; /* wallet locked / no node yet — badge stays as-is */ }
}
setInterval(_pollLetterUnread, 5000);
// LIVE MIRROR OF INCOMING MONEY (owner 2026-09-21: an incoming note took long enough to appear that the funds
// looked lost). The Wallet view re-reads the balance and the activity peek every 5 s while it is on screen, so a
// note that landed in a block shows within one poll of the node serving it — the same sub-1s local read the view
// makes on entry, never a remote query. Other views keep their own loaders; nothing polls while the app is hidden.
setInterval(() => {
  if (document.hidden || !holdingCurrent(state.holdings)) return;
  if (state.view === 'wallet') loadWallet(true);
  else if (state.view === 'activity') loadPaymentNotices('activityRecovery', false);
  // §17.6 (lane funds-brb33): the Earn view is a live mirror too — a stake the chain has not folded yet reads "confirming"
  // with Unstake disabled, and must flip to ready on its own while the user watches, never only on a tab re-entry. MEASURED
  // (brb33/p1-pins.log, F9): the one post-stake read left Unstake disabled for the flow's whole 15-minute wait.
  // `keepStatus` leaves the fresh "✓ Staked" line in place.
  else if (state.view === 'earn') loadEarn({ keepStatus: true });
  else if (state.view === 'governance') {
    refreshBondAvail(true);
    refreshDelegations(true);
  }
}, 5000);
(function _letterBadgeCss() {
  const st = document.createElement('style');
  st.textContent = '.launchpad-unread{position:absolute;top:-6px;left:28px;min-width:18px;height:18px;padding:0 5px;' +
    'border-radius:9px;background:#e5484d;color:#fff;font-size:11px;font-weight:700;display:flex;align-items:center;' +
    'justify-content:center;box-shadow:0 0 0 2px rgba(0,0,0,.55),0 2px 8px rgba(229,72,77,.55);z-index:3;pointer-events:none}';
  document.head.appendChild(st);
})();
(function wireDappProviderBridge() {
  window.addEventListener('message', async (ev) => {
    const d = ev.data;
    if (!d || d.type !== 'monerousd:rpc') return;
    const f = document.getElementById('dappFrame');
    if (!f || ev.source !== f.contentWindow) return;          // only the app we actually framed
    if (f.dataset.veil === '1') return;                        // a Veil site is answered as itself, below
    if (!_isDappOrigin(ev.origin)) { console.debug('[dapp-bridge] ignored foreign origin', ev.origin); return; }
    const reply = (payload) => { try { ev.source.postMessage(Object.assign({ type: 'monerousd:res', id: d.id }, payload), ev.origin); } catch (e) { console.debug('[dapp-bridge] reply failed', e); } };
    try { reply({ ok: true, result: await _dappProviderCallTracked(d.method, d.params) }); }
    catch (e) { reply({ ok: false, error: String((e && e.message) || e) }); }
  });
  // A VEIL SITE's requests: its sandboxed frame has an opaque origin ("null"), so it is known by the frame it is in and
  // the site this wallet opened there, and answered only as that site (`_veilSiteCall`).
  window.addEventListener('message', async (ev) => {
    const d = ev.data;
    const f = document.getElementById('dappFrame');
    if (!d || !f || ev.source !== f.contentWindow || f.dataset.veil !== '1') return;
    const name = _veilOf(_dapp.url);
    if (!name) return;
    if (d.type === 'monerousd:veil-page') {
      // the page now showing (a link inside the site, or to another site): kept in the wallet's history so Back steps to it
      const href = typeof d.href === 'string' && d.href.length < 2048 ? d.href : '';
      if (_veilOf(href) && href !== _dapp.url) { _dapp.url = href; paintBrowserBar(); }
      return;
    }
    if (d.type === 'monerousd:veil-back') { const b = document.getElementById('browserBack'); if (b && !b.disabled) b.click(); return; }
    if (d.type !== 'monerousd:rpc') return;
    const reply = (payload) => { try { ev.source.postMessage(Object.assign({ type: 'monerousd:res', id: d.id }, payload), '*'); } catch (e) { console.debug('[veil-bridge] reply failed', e); } };
    try { reply({ ok: true, result: await _veilSiteCall(name, String(d.method || ''), d.params || {}) }); }
    catch (e) { reply({ ok: false, error: String((e && e.message) || e) }); }
  });
})();
// ── WEBSITE CONNECT ─────────────────────────────────────────────────────────────────────────────────────────────
// A site opened in an ordinary browser on this computer (the official ion.monerousd.org, or the same pages served by
// this wallet's own node) reaches this wallet through the core's loopback door (src-tauri/src/web3_bridge.rs). The
// door hands each request to THIS page, which answers it with the same provider every app in this wallet's own
// browser uses, so a website and a framed app see one wallet. The door is only a carrier: every transaction a site
// asks for is built, proved and broadcast by this wallet through its own node, and every pool, token and NFT a site
// shows is read from that node. What a site may see is decided in the core (a grant per site); what a site may DO is
// decided by the user, one action at a time, in the sheets below.
const _web3 = { sites: [], waiting: [], asking: new Set(), armed: false, error: '' };
function web3Host(o) { try { return new URL(o).host; } catch (_) { return String(o || ''); } }
async function web3Refresh() {
  if (!IN_TAURI) return;
  try {
    const r = await _tauriInvoke('web3_sites');
    _web3.sites = (r && r.sites) || []; _web3.waiting = (r && r.waiting) || [];
  } catch (e) { console.debug('[web3] sites read failed', e); }
  paintWeb3Sites();
  for (const w of _web3.waiting) web3AskToConnect(w);
}
// The list under the launchpad: the sites linked now, each ended with one tap, and the way to link one.
function paintWeb3Sites() {
  const box = document.getElementById('launchpadWeb3'); if (!box) return;
  const rows = _web3.sites.map((s) => '<div class="web3-site"><span class="web3-dot"></span><b>' + escapeHtml(web3Host(s.origin)) + '</b>' +
    '<span class="web3-note">' + (s.balances ? 'sees your balances' : 'balances hidden') + '</span>' +
    (s.balances ? '<button type="button" class="btn btn-ghost btn-sm" data-web3-hide="' + escapeHtml(s.origin) + '">Hide balances</button>' : '') +
    '<button type="button" class="btn btn-ghost btn-sm" data-web3-end="' + escapeHtml(s.origin) + '">End</button></div>').join('');
  box.innerHTML = '<div class="web3-head"><b>Websites</b><span class="web3-note">' +
      (_web3.sites.length ? _web3.sites.length + ' linked to this wallet' : 'Use this wallet on a website in your own browser') + '</span></div>' + rows +
    '<div class="web3-actions"><button type="button" class="btn btn-primary btn-sm" id="web3Arm">Connect a website</button>' +
    '<button type="button" class="btn btn-ghost btn-sm" id="web3Local">Open IonSwap in my browser</button></div>' +
    '<div class="web3-note" id="web3Said">' + escapeHtml(_web3.error || (_web3.armed ? 'Ready: press Connect on the website now. This closes by itself after five minutes.' : '')) + '</div>';
  const arm = box.querySelector('#web3Arm');
  if (arm) arm.onclick = async () => {
    try { await _tauriInvoke('web3_arm'); _web3.armed = true; _web3.error = ''; }
    catch (e) { _web3.armed = false; _web3.error = String((e && e.message) || e); }
    paintWeb3Sites();
  };
  // the same IonSwap pages, served by THIS wallet's own node: the route that works when the official site is down
  const local = box.querySelector('#web3Local');
  if (local) local.onclick = async () => {
    try { await _tauriInvoke('web3_arm'); _web3.armed = true; _web3.error = ''; } catch (e) { _web3.error = String((e && e.message) || e); }
    openExternal(SOVEREIGN_BASE + '/ionswap-monerousd-org/');
    paintWeb3Sites();
  };
  box.querySelectorAll('[data-web3-end]').forEach((b) => { b.onclick = async () => { await _tauriInvoke('web3_end', { origin: b.dataset.web3End }); web3Refresh(); }; });
  box.querySelectorAll('[data-web3-hide]').forEach((b) => { b.onclick = async () => { await _tauriInvoke('web3_grant', { origin: b.dataset.web3Hide, what: 'balances', on: false }); web3Refresh(); }; });
}
// One site asks to connect: shown once, by name. Approving goes to the core, which asks again in its own prompt.
async function web3AskToConnect(r) {
  if (!r || !r.request || _web3.asking.has(r.request)) return;
  _web3.asking.add(r.request);
  let ok = false;
  try {
    const here = /^http:\/\/(127\.0\.0\.1|localhost)(:|$)/.test(String(r.origin));
    ok = await confirmCost({
      title: 'Connect ' + web3Host(r.origin) + ' to this wallet?', confirmLabel: 'Connect',
      lines: [{ label: 'Cost of connecting', usd: 0, detail: r.origin + (here ? ' (served by this computer)' : '') }],
      warning: 'Only connect a site you opened yourself. It will be able to read the chain through your node and to ask you for actions; each payment, swap, listing or creation it asks for is shown to you here with its cost before anything moves. It cannot see your address or your balances unless you allow that. End it at any time under Browser, Websites.',
    });
    const res = await _tauriInvoke('web3_decide', { request: r.request, approve: !!ok, balances: false });
    if (ok && res && res.linked) { _web3.armed = false; _web3.error = ''; }
  } catch (e) {
    _web3.error = 'The site was not connected: ' + String((e && e.message) || e);
    if (ok) { try { await _tauriInvoke('web3_decide', { request: r.request, approve: false, balances: false }); } catch (_) { /* already answered */ } }
  } finally { _web3.asking.delete(r.request); web3Refresh(); }
}
// One request a linked site made. A grant is the user's decision here; everything else is the wallet's own provider.
async function web3Answer(q) {
  if (!q || !q.id) return;
  const reply = (ok, result, error) => _tauriInvoke('web3_respond', { id: q.id, ok, result: result === undefined ? null : result, error: error || '' });
  try {
    if (q.method === 'grant') {
      // the one grant a website can be given (the core refuses any other: letters stay in the wallet)
      const what = String((q.params && q.params.what) || '');
      if (what !== 'balances') return reply(false, null, 'there is no such grant');
      const words = 'see your balances, what you hold and your activity';
      if (!(await confirmCost({ title: web3Host(q.origin) + ' asks to see your balances', confirmLabel: 'Allow',
        lines: [{ label: 'Cost', usd: 0, detail: 'nothing is spent' }],
        warning: 'If you allow it, ' + q.origin + ' can ' + words + ' until you end its connection. It still cannot move anything without your approval. Keep it hidden if you did not ask for this.' }))) return reply(true, { granted: false });
      await _tauriInvoke('web3_grant', { origin: q.origin, what, on: true });
      web3Refresh();
      return reply(true, { granted: true });
    }
    return reply(true, await _dappProviderCallTracked(q.method, q.params, { site: q.origin }));
  } catch (e) { return reply(false, null, String((e && e.message) || e)); }
}
(function wireWeb3Connect() {
  const T = window.__TAURI__;
  if (!IN_TAURI || !(T && T.event && T.event.listen)) return;
  T.event.listen('web3:connect-request', (ev) => { web3AskToConnect(ev && ev.payload); });
  T.event.listen('web3:request', (ev) => { web3Answer(ev && ev.payload); });
  T.event.listen('web3:armed', () => { _web3.armed = true; _web3.error = ''; web3Refresh(); });
  T.event.listen('web3:door-error', (ev) => { _web3.armed = false; _web3.error = String((ev && ev.payload && ev.payload.error) || 'the connect door could not open'); paintWeb3Sites(); });
  // a phone's browser handed a page to this wallet's own browser
  const browse = (url) => { if (url && typeof loadDapp === 'function') { try { switchView('browser'); } catch (_) { /* already there */ } loadDapp(url); } };
  T.event.listen('web3:browse', (ev) => browse(ev && ev.payload && ev.payload.url));
  _tauriInvoke('web3_pending_browse').then(browse).catch(() => {});
  web3Refresh(); // a request that arrived before this page was listening (the app was opened BY a site's link)
})();
// The launchpad apps render in a real inline <iframe> that FLOWS in the page layout: it fills #browserViewport
// (strictly below the toolbar band), hides with display:none, and truly detaches with about:blank — it NEVER
// composites over the wallet chrome (no native child webview, no floating overlay, no stuck box). Sovereign sites
// frame under the node CSP that names the wallet origin; clearnet subdomains send no frame-ancestors so they frame
// directly. The address bar mirrors the loaded URL (same-origin nav is read back on the frame's load event).
function dappFrameEl() {
  let f = document.getElementById('dappFrame');
  if (!f) {
    const vp = browserViewportEl(); if (!vp) return null;
    f = document.createElement('iframe');
    f.id = 'dappFrame'; f.className = 'dapp-frame';
    // `credentialless` gives the embedded site a FRESH, first-party-like storage partition instead of the blocked
    // third-party partition — so a site that reads localStorage on boot (every launchpad app does) doesn't throw and
    // render blank. `allow=storage-access` lets it request full storage on user activation when it needs to persist.
    try { f.credentialless = true; } catch (_) { /* older engines ignore it; the attribute below still applies */ }
    f.setAttribute('credentialless', '');
    if (_veilOf(_dapp.url)) {
      // a Veil site: an opaque origin of its own, scripts and forms only; no permission of any kind
      f.dataset.veil = '1';
      f.setAttribute('sandbox', 'allow-scripts allow-forms');
      f.setAttribute('allow', '');
      f.setAttribute('referrerpolicy', 'no-referrer');
    } else {
      f.setAttribute('allow', 'storage-access; clipboard-read; clipboard-write; fullscreen; payment; camera; microphone');
    }
    f.style.display = 'none';
    f.addEventListener('load', () => {
      const vp0 = browserViewportEl(); if (vp0) vp0.classList.remove('loading');
      // PAGE BY PAGE (user 2026-11-12: "our back bar doesnt take you back one page"): this window's own history holds
      // only the framed site's pages (the wallet never adds an entry of its own), so a load that lengthened it is a new
      // page, a load after a step is that step, and any other load replaced the page it was on.
      const pg = _dapp.page; const len = window.history.length;
      if (!pg.loaded) { pg.loaded = true; pg.depth = 0; pg.top = 0; }
      else if (pg.step) { pg.depth = Math.max(0, Math.min(pg.top, pg.depth + pg.step)); }
      else if (len > pg.len) { pg.depth += 1; pg.top = pg.depth; }
      pg.step = 0; pg.len = len;
      // a new page is in the frame: what the last one reported about its history no longer describes it
      _dapp.nav = null; paintBrowserBar();
      // Mirror same-origin (sovereign) in-page navigation into the address bar; cross-origin stays at the tile URL.
      try { const href = f.contentWindow.location.href; if (href && href !== 'about:blank') { _dapp.url = href; paintBrowserBar(); } } catch (_) { /* cross-origin — keep the tile URL */ }
      // Tell the framed app the wallet is here + the node is its backend, so it routes chain calls to us (not the VPS).
      _dappSayHello(f);
    });
    vp.appendChild(f);
  }
  return f;
}
function loadDapp(url, fromHistory) {
  const u = normBrowserUrl(url); if (!u) return;
  // a Veil site and a wallet app never share a frame: the sandbox is set when the frame is made
  const veil = !!_veilOf(u);
  const old = document.getElementById('dappFrame');
  // every visit gets a frame of its own, so its pages are the only history Back and Forward step through
  if (old && (old.getAttribute('src') !== u || (old.dataset.veil === '1') !== veil)) hideDappFrame();
  const lp = document.getElementById('dappLaunchpad'); if (lp) lp.style.display = 'none';
  hideSovereignBrowser();
  _dapp.url = u;
  // Wallet-level nav history (cross-origin iframes block contentWindow.history, so back/forward step THIS stack).
  if (!fromHistory && _dapp.history[_dapp.pos] !== u) {
    _dapp.history = _dapp.history.slice(0, _dapp.pos + 1);
    _dapp.history.push(u);
    _dapp.pos = _dapp.history.length - 1;
  }
  // a Veil frame may have moved on by a link inside the site, so a step through history always loads its page
  const f = dappFrameEl(); if (f) { f.style.display = 'block'; if (f.getAttribute('src') !== u) { _dapp.nav = null; const vp = browserViewportEl(); if (vp) vp.classList.add('loading'); f.setAttribute('src', u); } }
  const sov = document.getElementById('browserSovHome'); if (sov) sov.hidden = false;
  const badge = document.getElementById('browserConnBadge'); if (badge) badge.hidden = false;
  paintBrowserBar();
}
// What the address field shows for `url`. A desktop shows the address itself. A phone has room for a few words, and
// the address of an app this wallet serves is a loopback number that says nothing: there the field names the app
// (or the .mud site) until it is tapped, and shows the real address while it is being edited.
function browserTitleFor(url) {
  if (!url) return '';
  const app = LAUNCHPAD_APPS.find((a) => a.site && url.indexOf(sovUrl(a)) === 0);
  if (app) return app.name;
  const name = _veilOf(url);
  if (name) { const rest = url.slice(url.indexOf('/mud/' + name) + 5 + name.length); return name + '.mud' + (rest && rest !== '/' ? rest : ''); }
  return url;
}
// The toolbar says what it can do: Back is live whenever there is somewhere to go back TO (a page inside the open app,
// an earlier site, or the launchpad itself), Forward only when a step forward exists, Reload only with a page open.
function paintBrowserBar() {
  const open = !!_dapp.url;
  const nav = _dapp.nav;
  // the Sovereign page is the wallet's own page inside the Browser: Back leaves it for the launchpad too
  const sovHost = document.getElementById('pageSovereignHosting');
  const sovOpen = !open && !!sovHost && sovHost.style.display !== 'none';
  const set = (id, on) => { const b = document.getElementById(id); if (b) b.disabled = !on; };
  set('browserBack', open || sovOpen);
  set('browserForward', open && ((nav && nav.depth < nav.top) || _dapp.page.depth < _dapp.page.top || _dapp.pos < _dapp.history.length - 1));
  set('browserReload', open);
  const back = document.getElementById('browserBack');
  if (back) back.title = open && !((nav && nav.depth > 0) || _dapp.page.depth > 0 || _dapp.pos > 0) ? (_dapp.fromSovereign ? 'Back to Sovereign' : 'Back to the Launchpad') : 'Back';
  const bar = document.getElementById('browserUrl');
  if (bar && document.activeElement !== bar) {
    const phone = document.documentElement.classList.contains('m-phone');
    bar.value = open ? (phone ? browserTitleFor(_dapp.url) : _dapp.url) : (sovOpen ? (phone ? 'Sovereign' : 'sovereign://home') : '');
  }
}
function _dappAsk(dir) {
  const f = document.getElementById('dappFrame');
  if (!f || !f.contentWindow || !_dapp.url) return false;
  let origin;
  try { origin = new URL(f.getAttribute('src')).origin; } catch (e) { console.debug('[dapp-nav] no frame origin', e); return false; }
  if (!_isDappOrigin(origin)) return false;
  try { f.contentWindow.postMessage({ type: 'monerousd:nav', dir }, origin); return true; }
  catch (e) { console.debug('[dapp-nav] ask failed', e); return false; }
}
// The iframe lives in the Browser tab's own DOM, so switching tabs hides it with the view — no manual park needed.
function parkDapp() {}
function unparkDapp() {}
function syncDappBounds() {}
// Leaving an app takes its frame out of the page: the next app opens in a new one, with a history of its own (a frame
// that was only blanked kept the last app's pages behind the new one, so Back inside it stepped into a blank page).
function hideDappFrame() { const f = document.getElementById('dappFrame'); if (f) f.remove(); _dapp.nav = null; _dapp.page = { depth: 0, top: 0, len: window.history.length, step: 0, loaded: false }; }
function showLaunchpad() {
  _dapp.url = null; _dapp.fromSovereign = false;
  _dapp.history = []; _dapp.pos = -1;
  hideDappFrame();
  hideSovereignBrowser();   // leaving the Sovereign page → hide its host too, or #pageSovereignHosting stays stuck over the grid (the "blank box")
  const badge = document.getElementById('browserConnBadge'); if (badge) badge.hidden = true;
  const sov = document.getElementById('browserSovHome'); if (sov) sov.hidden = false;   // Sovereign is one tap away from anywhere in the Browser
  renderLaunchpad();
  paintBrowserBar();
}
// TESTNET TAP on the phone (owner 2026-09-21: "the testnet faucet app doesn't appear on iOS"): the tile's page is
// served by the node's sovereign host on 127.0.0.1:27752, which only the desktop runs (`serve-sites`). The phone's
// node runs in-process with no site host, so the tile called a dead port. On iOS the tile now asks the wallet's own
// node for the drip directly (`wallet_faucet_drip` → the node's testnet-only `/faucet/drip` door) and refreshes the
// balance — same door, same chain object, same settlement as the page.
async function tapFaucetNative(app) {
  const lp = document.getElementById('dappLaunchpad');
  const foot = lp ? lp.querySelector('.launchpad-footer') : null;
  const say = (t) => { if (foot) foot.textContent = t; };
  say('Testnet Tap · asking your node for 25 testnet USDm…');
  try {
    const r = await walletCore('wallet_faucet_drip', { amount_usdm: 25 });
    const txid = String((r && ((r.node_reply && r.node_reply.tx_id) || r.tx_id)) || '');
    say('Testnet Tap · 25 USDm published as a chain credit' + (txid ? ' (tx ' + txid.slice(0, 12) + '…)' : '') + ' — it lands with the next block.');
    setTimeout(renderBalance, 3000);
  } catch (e) {
    say('Testnet Tap · ' + (e && (e.message || e)));
  }
}
function openApp(app) {
  if (app.native) { openSovereignBrowser(); return; }   // Sovereign tile → the Sovereign page (pages/sovereign.js)
  // The Testnet Tap asks this wallet's own node directly on every system (wallet audit W11, lane speed5 2026-11-18):
  // the desktop used to open the faucet SITE from the node's site host on 127.0.0.1:27752, which showed a blank page
  // whenever that host was not up, with no word of why. Same door (/faucet/drip), same chain object, same settlement.
  if (app.id === 'faucet') { tapFaucetNative(app); return; }
  hideSovereignBrowser();
  // BOTH networks embed in the wallet's own webview (old-wallet parity): sovereign mode → the private node
  // mirror; clearnet mode → the real subdomain. The shield in the toolbar toggles which.
  loadDapp(appUrl(app));
}
// ── SOVEREIGN, the MonerousD Veil browser and publisher (dist/pages/sovereign.js) ──────────────────────────────
// The Sovereign tile opens the Sovereign page mounted INSIDE #browserViewport — the wallet's own DOM, sized by the
// layout (no iframe, no floating webview). A site it opens goes through window.openSovereignSite → loadDapp, the
// wallet's own browser surface; every byte of it is served and checked by this wallet's own node.
function hideSovereignBrowser() {
  const host = document.getElementById('pageSovereignHosting');
  if (host) host.style.display = 'none';
}
function openSovereignBrowser() {
  hideDappFrame();                                              // take any open app's frame out so nothing sits over this page
  _dapp.url = null; _dapp.history = []; _dapp.pos = -1;
  const lp = document.getElementById('dappLaunchpad'); if (lp) lp.style.display = 'none';
  const vp = browserViewportEl(); if (!vp) return;
  let host = document.getElementById('pageSovereignHosting');
  if (!host) { host = document.createElement('div'); host.id = 'pageSovereignHosting'; host.className = 'sov-host'; vp.appendChild(host); }
  host.style.display = 'block';
  const sov = document.getElementById('browserSovHome'); if (sov) sov.hidden = false;
  paintBrowserBar();
  if (typeof window.initSovereignHostingPage === 'function') window.initSovereignHostingPage();
}
// The Sovereign page opens a site through window.openSovereignSite; window.navigateTo('about:blank') goes back to the
// launchpad. Both lead to the wallet's own browser surface.
window.openSovereignSite = function (url) {
  hideSovereignBrowser(); hideDappFrame();
  _dapp.history = []; _dapp.pos = -1; _dapp.fromSovereign = true;
  loadDapp(url);
};
window.navigateTo = function (url) {
  hideSovereignBrowser();
  if (!url || url === 'about:blank') { showLaunchpad(); return; }
  loadDapp(url);
};
function renderLaunchpad() {
  const vp = browserViewportEl(); if (!vp) return;
  let lp = document.getElementById('dappLaunchpad');
  if (!lp) {
    lp = document.createElement('div');
    lp.id = 'dappLaunchpad'; lp.className = 'dapp-launchpad';
    vp.insertBefore(lp, vp.firstChild);
  }
  lp.style.display = '';
  const modeCopy = _lpState.sovereign
    ? 'SOVEREIGN mode — every app opens from your OWN node (127.0.0.1:27752), private + censorship-proof, no VPS.'
    : 'Every listed app is audited and runs on MoneroUSD reserves. Your keys stay in this wallet — each action requires approval.';
  lp.innerHTML = sanitizeHtml(
    '<div class="launchpad-hero"><div class="launchpad-hero-left">' +
      '<div class="launchpad-brand"><span class="m-mini" data-usdm-logo></span>' +
        '<div><h1 class="launchpad-title">MoneroUSD Launchpad</h1>' +
        '<div class="launchpad-sub">' + (_lpState.sovereign ? 'Sovereign · served by your node' : 'Trusted dApps on the privacy chain') + '</div></div></div>' +
      '<p class="launchpad-copy">' + modeCopy + '</p>' +
    '</div></div>' +
    '<div class="launchpad-grid" id="launchpadGrid"></div>' +
    '<div class="launchpad-footer">' + (_lpState.sovereign
        ? 'Sovereign mode is ON — click the shield to switch back to clearnet domains.'
        : 'Click the shield in the toolbar to browse every site locally on your own node.') + '</div>' +
    '<div class="launchpad-web3" id="launchpadWeb3"></div>');
  paintWeb3Sites();
  const grid = lp.querySelector('#launchpadGrid');
  // Testnet-only apps (the faucet) appear ONLY while the wallet is on testnet — a faucet has no place on mainnet.
  LAUNCHPAD_APPS.filter((app) => !app.testnetOnly || state.net === 'testnet').forEach((app) => {
    const card = document.createElement('button');
    card.type = 'button';
    card.className = 'launchpad-card' + (app.native ? ' launchpad-card--native launchpad-card--sovereign' : '');
    card.dataset.appId = app.id;
    const sovPill = (app.native || _lpState.sovereign)
      ? '<span class="launchpad-sov-pill" title="Served locally on 127.0.0.1:27752">Sovereign</span>' : '';
    const cta = app.native ? 'Enter sovereign mode' : (_lpState.sovereign ? 'Open (local)' : 'Open');
    card.dataset.app = app.id;
    card.innerHTML = sanitizeHtml(
      '<div class="launchpad-card-head" style="position:relative">' +
        (app.id === 'letter' ? '<span class="launchpad-unread" data-app-badge="letter" style="display:none"></span>' : '') +
        '<img class="launchpad-card-logo" src="' + escapeHtml(app.logo || '') + '" alt="" width="40" height="40" />' +
        '<div class="launchpad-card-title">' + escapeHtml(app.name) +
          (app.verified ? '<span class="launchpad-verified" title="Verified dApp">&#10003;</span>' : '') + sovPill + '</div>' +
      '</div>' +
      '<div class="launchpad-card-blurb">' + escapeHtml(app.blurb) + '</div>' +
      '<div class="launchpad-card-tags">' + app.tags.map((t) => '<span class="launchpad-tag">' + escapeHtml(t) + '</span>').join('') + '</div>' +
      '<div class="launchpad-card-cta">' + escapeHtml(cta) + ' <span aria-hidden="true">&rarr;</span></div>');
    // DB-373: a logo image that does not load shows the app's initial — wired as a LISTENER, not an inline `onerror=`
    // attribute, because the wallet's CSP runs no inline script.
    const logoImg = card.querySelector('.launchpad-card-logo');
    if (logoImg) logoImg.addEventListener('error', () => {
      const initial = document.createElement('div');
      initial.className = 'launchpad-card-logo-fb';
      initial.textContent = (app.name || '?').charAt(0);
      logoImg.replaceWith(initial);
    }, { once: true });
    card.addEventListener('click', () => { if (app.id === 'letter') { _letterUnread = 0; _paintLetterBadge(); try { const pr = _tauriInvoke('wallet_letter_inbox'); if (pr && pr.then) pr.then((r) => _letterMarkAllSeen((r && r.messages) || [])).catch(() => {}); } catch (e) { void e; } } }, { capture: true });
    card.addEventListener('click', () => openApp(app));
    grid.appendChild(card);
  });
  // The launchpad brand mark ([data-usdm-logo]) is created here, AFTER the startup paintLogos() ran — paint the
  // MoneroUSD coin into it now so the header logo shows (it was rendering as an empty box otherwise).
  paintLogos();
}
// Entering the Browser tab: if an app is already loaded, bring its webview back on-screen; else show the grid.
function loadBrowser() {
  if (_dapp.url) {
    const lp = document.getElementById('dappLaunchpad'); if (lp) lp.style.display = 'none';
    requestAnimationFrame(syncDappBounds);
  } else {
    showLaunchpad();
  }
}
(function wireBrowser() {
  const bar = document.getElementById('browserUrl');
  const go = document.getElementById('browserGo');
  const home = document.getElementById('browserHome');
  const sovHome = document.getElementById('browserSovHome');
  const reload = document.getElementById('browserReload');
  const back = document.getElementById('browserBack');
  const forward = document.getElementById('browserForward');
  const navGo = () => { const u = normBrowserUrl(bar && bar.value); if (u) loadDapp(u); };
  if (go) go.addEventListener('click', navGo);
  if (bar) bar.addEventListener('keydown', (e) => { if (e.key === 'Enter') navGo(); });
  if (home) home.addEventListener('click', showLaunchpad);
  // The shield opens Sovereign, the Veil's search, from wherever the Browser is (its results are kept).
  if (sovHome) sovHome.addEventListener('click', () => {
    _dapp.url = null; _dapp.history = []; _dapp.pos = -1; hideDappFrame(); openSovereignBrowser();
    if (typeof window.sovereignHome === 'function') window.sovereignHome();   // the search home, its bar ready to type in
  });
  // Backspace steps Back, as in a browser, whenever the person is not typing (inside a Veil page its own script asks)
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Backspace' || e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey || state.view !== 'browser') return;
    const t = e.target;
    if (t && (t.isContentEditable || /^(input|textarea|select)$/i.test(t.tagName))) return;
    if (back && !back.disabled) { e.preventDefault(); back.click(); }
  });
  // Reload: an app that reports its pages reloads the page it is ON (asked over the bridge, so no blank page is left in
  // its history). Any other page is re-fetched from its address (about:blank → src; cross-origin-safe).
  if (reload) reload.addEventListener('click', () => {
    if (!_dapp.url) return;
    if (_dapp.nav && _dappAsk('reload')) return;
    // the page again, in a frame of its own: blanking and refilling one frame left two pages in its history
    const u = _dapp.url; hideDappFrame(); loadDapp(u, true);
  });
  // Back, in the order a browser steps: a page back INSIDE the open app while it has one, then the site visited before
  // it, then the launchpad. Forward mirrors it. (The app's own pages live in a frame of another origin, so the wallet
  // asks the app to step: `monerousd:nav`, answered by the sites' lib/wallet-nav.js.)
  if (back) back.addEventListener('click', () => {
    if (_dapp.url && _dapp.nav && _dapp.nav.depth > 0 && _dappAsk('back')) return;
    // one page back inside the site the frame shows
    if (_dapp.url && _dapp.page.depth > 0) { _dapp.page.step = -1; window.history.back(); return; }
    if (_dapp.url && _dapp.pos > 0) { _dapp.pos--; loadDapp(_dapp.history[_dapp.pos], true); }
    else if (_dapp.url && _dapp.fromSovereign) { _dapp.url = null; hideDappFrame(); openSovereignBrowser(); }
    else showLaunchpad();
  });
  if (forward) forward.addEventListener('click', () => {
    if (_dapp.url && _dapp.nav && _dapp.nav.depth < _dapp.nav.top && _dappAsk('forward')) return;
    // one page forward inside the site, after a step back
    if (_dapp.url && _dapp.page.depth < _dapp.page.top) { _dapp.page.step = 1; window.history.forward(); return; }
    if (_dapp.url && _dapp.pos < _dapp.history.length - 1) { _dapp.pos++; loadDapp(_dapp.history[_dapp.pos], true); }
  });
  // The open app reports where it stands in its own pages; only the frame this wallet opened, on this node's origin.
  window.addEventListener('message', (ev) => {
    const d = ev.data;
    if (!d || d.type !== 'monerousd:navstate') return;
    const f = document.getElementById('dappFrame');
    if (!f || ev.source !== f.contentWindow || !_isDappOrigin(ev.origin) || !_dapp.url) return;
    const depth = Number(d.depth), top = Number(d.top);
    if (!Number.isInteger(depth) || !Number.isInteger(top) || depth < 0 || top < depth) return;
    _dapp.nav = { depth, top };
    if (typeof d.href === 'string' && d.href.length < 2048) {
      try { if (new URL(d.href).origin === ev.origin) _dapp.url = d.href; } catch (e) { console.debug('[dapp-nav] bad href', e); }
    }
    paintBrowserBar();
  });
  // the address field shows the real address while it is edited, and the app's name again when it is left (phone)
  if (bar) {
    bar.addEventListener('focus', () => { if (_dapp.url) { bar.value = _dapp.url; bar.select(); } });
    bar.addEventListener('blur', () => paintBrowserBar());
  }
  paintBrowserBar();
  // Keep the embedded webview aligned to #browserViewport as the window resizes.
  window.addEventListener('resize', () => { if (state.view === 'browser') syncDappBounds(); });
  // The embedded browser reports every navigation — mirror the REAL loaded URL into the address bar (MetaMask-style),
  // so the toolbar always shows the true site (https://ion.monerousd.org …), the actual origin.
  const T0 = window.__TAURI__;
  if (T0 && T0.event && T0.event.listen) {
    T0.event.listen('dapp:navigated', (evt) => {
      const u = evt && evt.payload; if (!u || !_dapp.url) return;
      _dapp.url = u;
      paintBrowserBar();
      const badge = document.getElementById('browserConnBadge'); if (badge) badge.hidden = false;
    });
  }
})();

const VIEW_LOADERS = { wallet: loadWallet, send: loadSend, receive: loadReceive, buy: loadBuy, activity: loadActivity, earn: loadEarn, borrow: loadBorrow, governance: loadGovernance, browser: loadBrowser, settings: loadSettings, merchant: loadMerchant };

// ⭐ §BR-4 — BORROW (R7 F8, ADOPTABLE A4): choose a size and how far Bitcoin may fall before the loan is liquidated; every cost
// and the liquidation price are shown in dollars before anything is sent; each loan shows how far Bitcoin is from its
// liquidation price, with a warning under 15 %.
let _borrowOpts = null;
let _borrowPoll = null;
let borrowOptionsRead = 0, borrowOpening = null;
function borrowBtc(sats) {
  const digits = sats.padStart(9,'0');
  return digits.slice(0,-8) + '.' + digits.slice(-8) + ' BTC';
}
function borrowFigures(x, mark) {
  const q = x?.offer;
  if (!q || ![x.l,x.k].every(n=>Number.isInteger(n) && n>=0 && n<=255) || q.l!==x.l || q.k!==x.k ||
      ![mark,q.scale,q.liquidation_word,q.principal_atomic,q.collateral_sats,q.deposit_sats,q.sweep_sats].every(s=>bondUnits(s)&&s!=='0') ||
      !bondUnits(q.fee_atomic) || ![q.rate_bps,q.cash_bps].every(n=>Number.isInteger(n)&&n>=0&&n<=10000)) return null;
  const price=BigInt(mark), scale=BigInt(q.scale), floor=BigInt(q.liquidation_word), principal=BigInt(q.principal_atomic);
  if (floor>price || BigInt(q.collateral_sats)+BigInt(q.sweep_sats)!==BigInt(q.deposit_sats) ||
      principal*BigInt(q.cash_bps)/10000n!==BigInt(q.fee_atomic) || principal!==ledgerUnitsAt(String(x.usdm),8) ||
      floor*100000000n%scale!==0n) return null;
  const marked = sats=>(BigInt(sats)*price+scale/2n)/scale;
  return {deposit:borrowBtc(q.deposit_sats),sweep:borrowBtc(q.sweep_sats),collateral:borrowBtc(q.collateral_sats),
    gross:marked(q.deposit_sats),sweepUsd:marked(q.sweep_sats),floor:floor*100000000n/scale,
    apr:atomicDecimal(q.rate_bps,2),interest:principal*BigInt(q.rate_bps)/10000n,
    drop:Number((price-floor)*1000n/price)/10};
}
function clearBorrowOptions() {
  _borrowOpts = null;
  for (const id of ['borrowSizes','borrowSize','borrowBand','borrowQuote','borrowPrice','borrowSizeNote'])
    document.getElementById(id)?.replaceChildren();
  document.getElementById('btnBorrow').disabled = true;
}
async function loadBorrow() {
  // the loans list follows the chain while the page is open (a deposit minting, a close landing)
  // and the page opens by itself once the network has what borrowing needs (a Bitcoin price from the validators)
  if (!_borrowPoll) _borrowPoll = setInterval(() => { if (state.view === 'borrow') { mintPendingBorrows(); renderBorrowPositions(); if (!_borrowOpts) loadBorrow(); } }, 5000);
  const st = document.getElementById('borrowStatus');
  const sizeSel = document.getElementById('borrowSize');
  const read = ++borrowOptionsRead, session = state.holdings, network = state.net;
  const current = ()=>read===borrowOptionsRead && session===state.holdings && network===state.net && !state.openingWallet;
  try {
    const o = await walletCore('wallet_borrow_options');
    if (!current()) return;
    if (!walletReplyOk(o) || !Array.isArray(o.options) || !o.default) throw Error('Loan quote unavailable.');
    const options=o.options.map(x=>({...x,figures:borrowFigures(x,o.price_word)})).filter(x=>x.figures);
    if (!options.length || new Set(options.map(x=>x.l+'-'+x.k)).size!==options.length)
      throw Error('Cannot verify the Bitcoin deposit amounts.');
    _borrowOpts = {...o,options};
    document.getElementById('borrowPrice').textContent = 'BTC ' + usdText(Number(o.price_word)/Number(options[0].offer.scale));
    const sizes = [...new Set(options.map((x) => x.l))];
    sizeSel.innerHTML = sizes.map((l) => {
      const u = options.find((x) => x.l === l).usdm;
      return '<option value="' + l + '"' + (l === o.default.l ? ' selected' : '') + '>' + Number(u).toLocaleString() + ' USDm</option>';
    }).join('');
    // the standard sizes, one tap each, and the amount box showing the one that is chosen
    const chips = document.getElementById('borrowSizes');
    if (chips) {
      chips.innerHTML = sizes.map((l) => '<button type="button" class="chip bw-size" data-l="' + Number(l) + '">' +
        Number(options.find((x) => x.l === l).usdm).toLocaleString() + '</button>').join('');
      chips.querySelectorAll('.bw-size').forEach((b) => b.addEventListener('click', () => borrowPickSize(Number(b.dataset.l), true)));
    }
    const typed = document.getElementById('borrowAmount');
    if (typed && !typed.value) borrowPickSize(sizes.includes(o.default.l) ? o.default.l : sizes[0], true); else borrowTyped();
    document.getElementById('btnBorrow').disabled = !!borrowOpening || !borrowChoice();
    st.textContent = '';
  } catch (e) {
    // no price on this network yet, or no wallet behind the page: said in words, and nothing looks like a dead box
    if (!current()) return;
    clearBorrowOptions();
    // Do not expose internal wallet errors or invite payment against an old quote.
    st.textContent = (e && e.notInApp) ? 'Open the MoneroUSD app to borrow.'
      : 'We couldn’t verify a loan quote. This page will retry automatically. Wait for a new quote before borrowing.';
  }
  renderBorrowPositions();
}
// The standard size nearest to what was typed (the smaller one on a tie).
function borrowNearestSize(amount) {
  if (!_borrowOpts) return null;
  const sizes = [...new Set(_borrowOpts.options.map((x) => x.l))].map((l) => ({ l, usdm: Number(_borrowOpts.options.find((x) => x.l === l).usdm) }));
  sizes.sort((a, b) => Math.abs(a.usdm - amount) - Math.abs(b.usdm - amount) || a.usdm - b.usdm);
  return sizes[0] || null;
}
// Choose a size: the wallet's record, the lit chip, and (when asked) the amount box.
function borrowPickSize(l, fill) {
  if (!_borrowOpts) return;
  const sel = document.getElementById('borrowSize');
  sel.value = String(l);
  const usdm = Number((_borrowOpts.options.find((x) => x.l === l) || {}).usdm || 0);
  for (const b of document.querySelectorAll('#borrowSizes .bw-size')) b.classList.toggle('active', Number(b.dataset.l) === l);
  const typed = document.getElementById('borrowAmount');
  if (fill && typed) typed.value = String(usdm);
  const asked = typed ? parseFloat(typed.value) : usdm;
  const note = document.getElementById('borrowSizeNote');
  if (note) note.textContent = asked > 0 && Math.abs(asked - usdm) > 1e-9
    ? 'Loans come in standard sizes, so no loan can be told from another. The nearest to ' + Number(asked).toLocaleString() + ' is ' + usdm.toLocaleString() + ' USDm; for more, open another loan.'
    : '';
  renderBorrowBands();
}
function borrowTyped() {
  const amount = parseFloat((document.getElementById('borrowAmount') || {}).value);
  if (!_borrowOpts) return;
  if (!(amount > 0)) {
    document.getElementById('borrowSizeNote').textContent = 'Enter how much USDm you want to borrow.';
    renderBorrowQuote();
    return;
  }
  const near = borrowNearestSize(amount);
  if (near) borrowPickSize(near.l, false);
}
document.getElementById('borrowAmount')?.addEventListener('input', borrowTyped);
function borrowChoice() {
  if (!_borrowOpts || !validatorSatUnits(document.getElementById('borrowAmount').value) ||
      !document.getElementById('borrowSize').value || !document.getElementById('borrowBand').value) return null;
  const l = Number(document.getElementById('borrowSize').value);
  const k = Number(document.getElementById('borrowBand').value);
  return _borrowOpts.options.find((x) => x.l === l && x.k === k) || null;
}
function renderBorrowBands() {
  if (!_borrowOpts) return;
  const l = Number(document.getElementById('borrowSize').value);
  const bands = _borrowOpts.options.filter((x) => x.l === l);
  // the safety already chosen stays chosen when the amount changes
  const had = document.getElementById('borrowBand').value;
  const keep = had !== '' && bands.some((x) => x.k === Number(had)) ? Number(had) : _borrowOpts.default.k;
  document.getElementById('borrowBand').innerHTML = bands.map((x) =>
    '<option value="' + x.k + '"' + (x.k === keep ? ' selected' : '') + '>Liquidated below ' + usdAtomicText(x.figures.floor) +
    ' (Bitcoin −' + x.figures.drop + '%) · deposit ' + x.figures.deposit + '</option>').join('');
  renderBorrowQuote();
}
function renderBorrowQuote() {
  const x = borrowChoice();
  const q = document.getElementById('borrowQuote');
  document.getElementById('btnBorrow').disabled = !!borrowOpening || !x;
  if (!x) { q.textContent = ''; return; }
  const f=x.figures;
  q.textContent = 'Deposit ' + f.deposit + ' (about ' + usdAtomicText(f.gross) + '), including ' + f.sweep +
    ' to move it into custody. You receive ' + potDecimal(x.offer.principal_atomic) + ' USDm. Interest is ' +
    f.apr + '% a year, paid when you repay. Below ' + usdAtomicText(f.floor) + ' (' + f.drop +
    '% below today) your Bitcoin repays the loan and you keep the USDm.';
}
document.getElementById('borrowSize')?.addEventListener('change', renderBorrowBands);
document.getElementById('borrowBand')?.addEventListener('change', renderBorrowQuote);
document.getElementById('btnBorrow')?.addEventListener('click', doBorrow);
async function doBorrow() {
  const st = document.getElementById('borrowStatus'), btn = document.getElementById('btnBorrow');
  if (borrowOpening || state.openingWallet) return;
  const x = borrowChoice();
  if (!x) { st.textContent = 'Choose how much and how safe first.'; return; }
  const q = x.offer, f = x.figures, amount = document.getElementById('borrowAmount').value;
  const revision = _paymentRevision, session = state.holdings, network = state.net;
  const ticket = borrowOpening = {};
  const current = ()=>borrowOpening===ticket && !state.openingWallet && revision===_paymentRevision &&
    session===state.holdings && network===state.net;
  const unchanged = ()=>borrowChoice()===x && amount===document.getElementById('borrowAmount').value;
  const dep = document.getElementById('borrowDeposit');
  const principal = potDecimal(q.principal_atomic) + ' USDm';
  btn.disabled = true;
  let requested = false;
  try {
    const ok = await confirmCost({
      title:'Borrow ' + principal + ' against Bitcoin', confirmLabel:'Get my deposit address',
      lines:[
        {label:'You deposit',usdAtomic:f.gross,exact:true,detail:f.deposit + ' at the current Bitcoin price'},
        {label:'Included Bitcoin network fee',usdAtomic:f.sweepUsd,exact:true,detail:f.sweep + ' to move the deposit into custody'},
        {label:'You receive',usdAtomic:q.principal_atomic,exact:true,detail:principal + ' against ' + f.collateral + ' in collateral'},
        {label:'Interest',usdAtomic:f.interest,exact:true,detail:f.apr + '% a year, charged only when you repay'},
        {label:'Wallet fee (' + (q.cash_bps / 100).toFixed(2) + '%, once the deposit mints)',usdAtomic:q.fee_atomic,exact:true,detail:APP_FEE_DETAIL},
        {label:'Liquidation price',usdAtomic:f.floor,exact:true,detail:'Bitcoin ' + f.drop + '% below today'}
      ],
      warning:'If Bitcoin falls below ' + usdAtomicText(f.floor) + ', your Bitcoin repays the loan and you do not get it back. You keep the ' +
        principal + '. Send exactly the amount shown to the next address on the Bitcoin network.'
    });
    if (!current() || !ok) return;
    if (!unchanged()) { st.textContent='The loan changed. Review it again. Nothing was requested.'; return; }
    dep.replaceChildren();
    requested = true;
    st.textContent = 'Requesting your deposit address…';
    const r = await walletCore('wallet_borrow_open',{l:x.l,k:x.k,reviewed:q});
    if (!current()) return;
    if (!unchanged() || !walletReplyOk(r) || typeof r.swap_id!=='string' || !r.swap_id.trim() ||
        typeof r.deposit_address!=='string' || !/^\S{40,}$/.test(r.deposit_address) ||
        !Object.keys(q).every(key=>r.offer?.[key]===q[key])) {
      st.textContent='Cannot match this address to the reviewed loan. Do not send Bitcoin.';
      return;
    }
    dep.innerHTML = depositBlockHtml('Send ' + f.deposit + ' to',r.deposit_address,
      'Collateral ' + f.collateral + ' · included fee ' + f.sweep + '. You receive ' + principal + ' after confirmation.');
    fillDepositBlock(dep,'BTC',r.deposit_address);
    st.textContent = '';
    startSwapPoll(r.swap_id);
    renderBorrowPositions();
  } catch (e) {
    if (current()) st.textContent = requested ? 'Deposit address unconfirmed. Do not send Bitcoin. ' + String(e?.message || e) :
      'Nothing was requested.';
  } finally {
    if (borrowOpening===ticket) { borrowOpening=null; btn.disabled=!borrowChoice(); }
  }
}
// The honest auto-mint for a loan's deposit (the Buy page's `wallet_try_mint`): the node mints only once the real deposit has
// confirmed on Bitcoin, so asking while the deposit is pending is safe and asks again on the next tick.
let _borrowMinting = false;
async function mintPendingBorrows() {
  if (_borrowMinting) return;
  _borrowMinting = true;
  try {
    const p = await walletCore('wallet_borrow_positions');
    for (const x of (p.positions || [])) {
      if (['awaiting_reserve', 'awaiting_deposit', 'deposit_detected', 'gathering_quorum', 'published'].includes(x.status)) {
        await walletCore('wallet_try_mint', { swap_id: x.swap_id }).catch(() => null);
      }
    }
  } catch (_) {
  } finally {
    _borrowMinting = false;
  }
}
let borrowRead = 0, repayReview = null;
function resetBorrowPositions() {
  borrowRead++;
  borrowOptionsRead++;
  borrowOpening = null;
  clearBorrowOptions();
  document.getElementById('borrowAmount').value = '';
  document.getElementById('borrowStatus').textContent = '';
  repayReview = null;
  document.getElementById('borrowPositions')?.replaceChildren();
  document.getElementById('borrowDeposit')?.replaceChildren();
}
function repaymentAmounts(q) {
  if (![q?.principal_atomic,q?.debt_atomic,q?.fee_atomic,q?.collateral_sats].every(bondUnits) ||
      q.fee_atomic !== String(paymentUnits(String(NETWORK_FEE_USD))) || q.collateral_sats === '0') return null;
  const principal = BigInt(q.principal_atomic), debt = BigInt(q.debt_atomic), total = debt + BigInt(q.fee_atomic);
  if (!principal || debt < principal || !bondUnits(String(total))) return null;
  return {principal, debt, total, interest:debt - principal, btc:potDecimal(q.collateral_sats)};
}
function repaymentRelay(r, id, addr, quote, total) {
  return walletReplyOk(r) && r.relayed === true && r.swap_id === id && r.payout_to === addr &&
    Object.keys(quote).every(key=>r.repayment?.[key] === quote[key]) &&
    bondUnits(r.input_atomic) && bondUnits(r.change_atomic) && BigInt(r.input_atomic) === total + BigInt(r.change_atomic);
}
async function renderBorrowPositions() {
  const box = document.getElementById('borrowPositions');
  if (!box || repayReview || state.openingWallet) return;
  const read = ++borrowRead, session = state.holdings, network = state.net;
  const p = await walletCore('wallet_borrow_positions').catch(()=>null);
  if (read !== borrowRead || repayReview || session !== state.holdings || network !== state.net || state.openingWallet) return;
  if (!walletReplyOk(p) || !Array.isArray(p.positions) ||
      p.positions.some(x=>typeof x?.swap_id !== 'string' || !x.swap_id) ||
      new Set(p.positions.map(x=>x.swap_id)).size !== p.positions.length) {
    box.textContent = 'Loan status unavailable. Waiting for a fresh balance.';
    return;
  }
  if (!p.positions.length) { box.innerHTML = '<div class="settings-empty">No loans yet.</div>'; return; }
  // Leave a partly entered payout address alone on an unchanged five-second refresh.
  const html = p.positions.map(x=>{
    const bill = repaymentAmounts(x.repayment), closing = x.status === 'closing';
    const head = '<div class="settings-row borrow-pos" data-swap="' + escapeHtml(x.swap_id) + '">';
    if (!bill) return head + '<div>Exact loan amounts unavailable. Check again after refresh.</div></div>';
    const summary = '<div><b>' + potDecimal(bill.principal) + ' USDm</b> · ' + escapeHtml(x.status) +
      (closing || x.status === 'liquidated' ? '' : ' · owes ' + potDecimal(bill.debt) + ' USDm') + ' · ' + bill.btc + ' BTC</div>';
    if (closing) return head + summary + '<div class="send-status borrow-repay-status">Repayment submitted. Finality and Bitcoin return unconfirmed.</div></div>';
    return head + summary +
      (x.status === 'liquidated' ? '' : '<div class="muted">Liquidated below ' + usdText(x.liquidation_usd) + ' — Bitcoin is ' + Number(x.drop_pct).toFixed(1) + '% above it</div>') +
      (x.warning && x.status === 'minted' ? '<div class="confirm-warning borrow-warning">⚠ Close to liquidation. Bitcoin is less than 15% above this loan’s liquidation price. Repay now to keep your Bitcoin.</div>' : '') +
      (x.status === 'minted' ? '<input class="amt-input borrow-payout" placeholder="Bitcoin address for your collateral" />' +
        '<button class="btn btn-primary borrow-repay">Repay and get my Bitcoin back</button>' : '') +
      '<div class="send-status borrow-repay-status"></div></div>';
  }).join('');
  const drafts = new Map();
  for (const row of box.querySelectorAll('.borrow-pos')) {
    const input = row.querySelector('.borrow-payout');
    if (input) drafts.set(row.dataset.swap,{value:input.value,focused:input===document.activeElement});
  }
  box.innerHTML = html;
  for (const button of box.querySelectorAll('.borrow-repay')) {
    const row = button.closest('.borrow-pos'), draft = drafts.get(row.dataset.swap);
    if (draft) {
      const input = row.querySelector('.borrow-payout');
      input.value = draft.value;
      if (draft.focused) input.focus({preventScroll:true});
    }
    button.addEventListener('click',()=>doRepay(row,p));
  }
}
async function doRepay(row, p) {
  const id = row.dataset.swap, x = p.positions.find(y=>y.swap_id === id);
  const st = row.querySelector('.borrow-repay-status'), btn = row.querySelector('.borrow-repay');
  const field = row.querySelector('.borrow-payout'), addr = field?.value.trim();
  const q = x?.repayment, bill = repaymentAmounts(q);
  if (!bill || x.status !== 'minted' || !btn || btn.disabled || repayReview || state.openingWallet || !row.isConnected) return;
  if (!addr) { st.textContent = 'Enter the Bitcoin address your collateral returns to.'; return; }
  const ticket = repayReview = {}, revision = _paymentRevision, network = state.net, session = state.holdings;
  const current = ()=>repayReview === ticket && !state.openingWallet && session === state.holdings &&
    network === state.net && revision === _paymentRevision && row.isConnected;
  borrowRead++;
  btn.disabled = true;
  let sent = false;
  try {
    const approved = await confirmCost({
      title:'Repay and get your Bitcoin back', confirmLabel:'Repay',
      lines:[
        {label:'Principal',usdAtomic:bill.principal,exact:true},
        {label:'Interest',usdAtomic:bill.interest,exact:true},
        {label:'You repay',usdAtomic:bill.debt,exact:true,detail:potDecimal(bill.debt) + ' USDm including interest'},
        {label:'Network fee',usdAtomic:q.fee_atomic,exact:true},
        {label:'Total debit',usdAtomic:bill.total,exact:true,detail:potDecimal(bill.total) + ' USDm from one note'},
        {label:'Bitcoin returned',usd: Number(q.collateral_sats) / 1e8 * Number(p.usd_per_btc),
          detail:bill.btc + ' BTC to ' + addr}
      ],
      warning:'Check the full address. Bitcoin sent to a wrong address cannot be recovered. The return may arrive in multiple batches.'
    });
    if (!current() || !approved) return;
    if (addr !== field.value.trim() || row.dataset.swap !== id) {
      st.textContent = 'Repayment changed. Nothing was submitted.';
      return;
    }
    st.textContent = 'Submitting repayment…';
    sent = true;
    const r = await walletCore('wallet_borrow_close',{swap_id:id,payout_to:addr,reviewed:q});
    if (!current()) return;
    st.textContent = repaymentRelay(r,id,addr,q,bill.total) ?
      'Repayment submitted. ' + potDecimal(bill.total) + ' USDm including fee · ' + potDecimal(r.change_atomic) +
      ' USDm change. Finality and Bitcoin return unconfirmed.' :
      'Repayment unconfirmed. Check the loan before trying again.';
  } catch (e) {
    if (current()) st.textContent = sent ? 'Repayment unconfirmed. Check the loan before trying again.' : 'Nothing was submitted.';
  } finally {
    if (repayReview === ticket) {
      repayReview = null;
      if (!sent) btn.disabled = false;
    }
  }
}

// The view router — activate one nav item + one view, then load that view's live data.
function switchView(name) {
  if (!VIEW_LOADERS[name]) return;
  _paymentRevision++;
  // Leaving the Browser tab: park the embedded dApp webview off-screen so it never floats over another view.
  // Leaving the Browser tab closes the open app (wallet audit W21, lane speed5 2026-11-18): MEASURED in the shipped app,
  // after the Testnet Tap page was opened and the person moved to Receive and then Pay, the wallet's views stopped
  // repainting (the sidebar kept "Receive" lit, Pay showed only its card, Wallet showed nothing). The app frame is taken
  // out of the page on the way out, as `hideDappFrame` says a left app must be; returning shows the launchpad.
  if (state.view === 'browser' && name !== 'browser') { parkDapp(); try { showLaunchpad(); } catch (_) { hideDappFrame(); } }
  state.view = name;
  for (const b of document.querySelectorAll('.nav-item')) b.classList.toggle('active', b.dataset.view === name);
  for (const v of document.querySelectorAll('.view')) v.classList.toggle('active', v.dataset.view === name);
  // Browser tab is FULL-BLEED (a real browser fills the whole content area, edge-to-edge). Drop the content
  // padding + 720px column cap only while it's active; every other view keeps the normal boxed layout.
  const contentEl = document.querySelector('.content');
  if (contentEl) contentEl.classList.toggle('content--browser', name === 'browser');
  VIEW_LOADERS[name]();
}
document.getElementById('nav').addEventListener('click', (e) => {
  const item = e.target.closest('.nav-item'); if (item) switchView(item.dataset.view);
});
// Mobile hamburger drawer — the bottom bar shows only Wallet · Buy/Sell · Browser; the drawer holds EVERY section
// (rebuilt from #nav each open so active-state + any new tab stay in sync) plus Logout.
(function wireMobileNav() {
  const btn = document.getElementById('mobileMenuBtn');
  const drawer = document.getElementById('mobileDrawer');
  const panel = document.getElementById('mobileDrawerPanel');
  if (!btn || !drawer || !panel) return;
  const closeDrawer = () => { drawer.hidden = true; };
  btn.addEventListener('click', () => {
    panel.innerHTML = '';
    document.querySelectorAll('#nav .nav-item').forEach((src) => {
      const b = document.createElement('button');
      b.className = 'mobile-drawer-item' + (src.classList.contains('active') ? ' active' : '');
      b.replaceChildren(...Array.from(src.childNodes, (n) => n.cloneNode(true)));
      b.addEventListener('click', () => { switchView(src.dataset.view); closeDrawer(); });
      panel.appendChild(b);
    });
    const logout = document.getElementById('btnLogout');
    if (logout) {
      const b = document.createElement('button');
      b.className = 'mobile-drawer-item';
      b.innerHTML = '<span class="nav-ic">⏻</span> Logout';
      b.addEventListener('click', () => { closeDrawer(); logout.click(); });
      panel.appendChild(b);
    }
    drawer.hidden = false;
  });
  drawer.addEventListener('click', (e) => { if (e.target === drawer) closeDrawer(); }); // tap backdrop to close
})();
// Top-bar network selector — surfaces the wallet's real Mainnet/Testnet control (the SAME state + node probe the
// welcome screen's toggle drives) on the mobile header, alongside the live block height.
(function wireTopbarNet() {
  const btn = document.getElementById('mtbNet');
  const menu = document.getElementById('mtbNetMenu');
  const label = document.getElementById('mtbNetLabel');
  if (!btn || !menu) return;
  const items = [].slice.call(menu.querySelectorAll('button[data-net]'));
  const reflect = () => {
    if (label) label.textContent = state.net;
    items.forEach((b) => b.classList.toggle('active', b.dataset.net === state.net));
  };
  reflect();
  const close = () => { menu.hidden = true; btn.setAttribute('aria-expanded', 'false'); };
  btn.addEventListener('click', (e) => {
    e.stopPropagation();
    menu.hidden = !menu.hidden;
    btn.setAttribute('aria-expanded', String(!menu.hidden));
  });
  items.forEach((b) => b.addEventListener('click', () => {
    const net = b.dataset.net; close();
    if (net === state.net || b.disabled || !NET_OPEN(net)) return;
    state.net = net;
    resetWalletSessionState();
    openNativeHoldings().then(open => { if (open) { renderBalance(); homeStatusPoll(); } });
    try { localStorage.setItem('monerousd.net', net); } catch (_) { /* private mode — session-only is fine */ }
    // Drive the SAME control the welcome screen uses: sync its toggle + re-probe the node on the chosen network.
    document.querySelectorAll('#netToggle button').forEach((t) => t.classList.toggle('active', t.dataset.net === net));
    reflect();
    if (typeof probeNode === 'function') probeNode();
  }));
  document.addEventListener('click', (e) => { if (!menu.hidden && !menu.contains(e.target) && e.target !== btn) close(); });
})();
// In-content shortcuts (Receive chip on the balance card, "View all" on the activity peek).
document.querySelectorAll('[data-goto]').forEach((b) => b.addEventListener('click', () => {
  if (b.dataset.buymode) state.buyMode = b.dataset.buymode; // home Buy/Sell chips preselect the swap direction
  switchView(b.dataset.goto);
}));
// Pay / Request(POS) segmented toggle under the debit card (the merged Pay hub).
document.querySelectorAll('#segPay, #segRequest').forEach((b) => b.addEventListener('click', () => setSendMode(b.dataset.mode)));
document.getElementById('btnBuyQuote')?.addEventListener('click', doBuyQuote);
document.getElementById('btnAddMoney')?.addEventListener('click', addMoneyWithBitcoin);

// ⭐ ADOPTABLE A1 + §BR-6 — ADD MONEY WITH BITCOIN IN ONE TAP: no amount to type. The wallet opens one fresh address of its
// own Bitcoin vault; whatever arrives is mixed with other people's coins (Auto-OPSEC, on by default) and deposited as private
// USDm. Nothing is spent in the app, so the costs are shown in dollars beside the address, before the user sends anything.
async function addMoneyWithBitcoin() {
  state.buyMode = 'buy';
  state.buyAsset = 'BTC';
  switchView('buy');
  const rows = document.getElementById('buyRows');
  const costs = document.getElementById('addMoneyCosts');
  if (!state.autoOpsec) {
    if (rows) rows.innerHTML = '<div class="settings-empty">Auto-OPSEC is off: enter an amount above to get a deposit address. It will NOT be private.</div>';
    return;
  }
  if (rows) rows.innerHTML = '<div class="settings-empty">Opening your private Bitcoin address…</div>';
  try {
    const r = await walletCore('wallet_mix_start');
    state.mixPlanId = r.plan && r.plan.plan_id;
    renderMixPlans([r.plan]);
    startMixPoll();
  } catch (e) {
    if (rows) rows.innerHTML = '<div class="settings-empty">Could not open an address: ' + escapeHtml(String(e && (e.message || e))) + '</div>';
    return;
  }
  if (!costs) return;
  costs.classList.remove('hidden');
  const base = 'Send any amount of Bitcoin, from any wallet or exchange. <b>Wallet fee:</b> 0.10% of each deposit, once it mints. ' +
    '<b>Mixing:</b> free. Under 0.0001 BTC stays in your Bitcoin vault. Making it private takes a few minutes with this wallet open.';
  costs.innerHTML = base;
  try {
    const p = await walletCore('wallet_asset_price', { asset: 'BTC' });
    const q = await walletCore('wallet_mix_quote', { btc: 0.001 });
    const px = Number(p.usd);
    costs.innerHTML = base + ' <b>Example:</b> 0.001 BTC (' + usdText(0.001 * px) + ') gives ≈ ' + usdText(Number(q.usdm)) +
      ' of USDm; Bitcoin network fees ≈ ' + usdText(Number(q.bitcoin_fees_btc) * px) + ' (paid to Bitcoin miners).';
  } catch (_) {
    costs.innerHTML = base + ' Bitcoin network fees are shown in dollars as soon as your node prices Bitcoin.';
  }
}

async function openHome() {
  if (!await openNativeHoldings()) return;
  showScreen('screen-home');
  switchView('wallet');
  homeStatusPoll();
}

// Home status is a live mirror of the node too — poll the O(1) /get_info so the block height stays
// live in BOTH the sidebar footer and the Wallet view header.
async function homeStatusPoll() {
  const session = state.holdings;
  if (!holdingCurrent(session) || session.polling) return;
  const foot = document.getElementById('homeStatus');
  const conn = document.getElementById('homeConn');
  if (!foot) return;
  clearTimeout(session.homeTimer);
  session.polling = true;
  try {
    const info = await nodeRpc('/get_info');
    if (!holdingCurrent(session)) return;
    // Canonical GHOSTDAG height = selected-tip blue_score (see probeNode); `blocks` is only the in-memory DAG size.
    const h = info && (info.blue_score != null ? info.blue_score : (info.height != null ? info.height : info.blocks));
    if (h != null) {
      session.startingSince = 0;
      const txt = '● block ' + Number(h).toLocaleString();
      foot.textContent = txt; foot.style.color = 'var(--good)'; foot.title = '';
      // Live mirror of the canonical network descriptor: show which network this node is on. Loaded once
      // (net is per-session), and the door is open for a chain-parity warning once the canonical chain_id
      // is published. Retry an unavailable descriptor at the next poll.
      if (!session.netInfo) {
        const descriptor = await walletCore('wallet_network_info').catch(() => null);
        if (!holdingCurrent(session)) return;
        if (descriptor) session.netInfo = learnSiteHost(descriptor);
      }
      const _netInfo = session.netInfo;
      // Chain-split auto-detector: green ✓ when the node is on THE canonical chain, red warning if it drifted
      // onto a fork/stale chain (surfaced, never silent). Neutral when unknown (unreachable / not-yet-pinned).
      const netLabel = (_netInfo && _netInfo.net)
        ? (' · ' + escapeHtml(_netInfo.net) + (_netInfo.on_canonical === false
            ? ' <span style="color:var(--bad,#e5484d)">⚠ off-canonical chain</span>'
            : (_netInfo.on_canonical === true ? ' <span style="color:var(--good)">✓</span>' : '')))
        : '';
      // Mirror the same live height + network onto the mobile top bar (right of the MoneroUSD brand).
      const mtbBlock = document.getElementById('mtbBlock');
      if (mtbBlock) mtbBlock.textContent = Number.isFinite(Number(h)) && Number(h) > 0 ? 'block ' + Number(h).toLocaleString() : 'on chain';
      const mtbNetLabel = document.getElementById('mtbNetLabel');
      if (mtbNetLabel) mtbNetLabel.textContent = (_netInfo && _netInfo.net) || state.net;
      if (conn) {
        conn.title = '';
        // JOIN-MESH-OR-NOTHING mirror (same rule as probeNode): amber "Joining mesh…" until this node has
        // adopted/grafted from a live peer; green "Connected" only once it is actually on the mesh chain.
        if (info.mesh_joined === false) {
          conn.innerHTML = '● Joining mesh… · block <b>' + Number(h).toLocaleString() + '</b> · dialing peers' + netLabel;
          conn.style.color = 'var(--warn, #f5a623)';
        } else {
          conn.innerHTML = '● Connected · block <b>' + Number(h).toLocaleString() + '</b> · width ' + Number(info.dag_width ?? 32) + netLabel;
          conn.style.color = 'var(--good)';
        }
      }
      // AUTO-AGGREGATE, NO REFRESH: whenever the chain advances (a new block may carry a note received or a spend),
      // re-read + re-render the balance and AUTO-PERSIST the owned-note store. The total stays live on its own —
      // the user never clicks Refresh. Height-gated so an idle chain does no needless re-scan / disk write.
      if (h !== session.lastHeight) {
        session.lastHeight = h;
        if (document.getElementById('homeBalance')) renderBalanceLater();
      }
    } else {
      await showNodeStarting(foot, conn, session);
    }
  } catch (_) {
    if (holdingCurrent(session)) await showNodeStarting(foot, conn, session);
  } finally {
    session.polling = false;
    if (holdingCurrent(session)) session.homeTimer = setTimeout(() => {
      if (holdingCurrent(session)) homeStatusPoll();
    }, 4000);
  }
}

// THE NODE'S STATE IS NEVER A MYSTERY (wallet audit W3, lane speed5 2026-11-18). "starting your node…" used to stay up
// forever while the node had refused to start and said why only in its log. After the start window (the wallet waits up
// to 50 s for its own node, ensure_node), the home screen shows the reason the node gave, in the status line.
// TEST USDm IN ONE TAP ON THE TESTNET (wallet audit W10): the testnet's way in is the tap, which sat three screens deep
// (Browser → Testnet Tap) while the home screen offered only a Bitcoin deposit. On the testnet the home screen offers it
// first; the drip is the node's testnet-only door (403 on mainnet), so the button is shown only off mainnet.
(function wireTestTap() {
  const b = document.getElementById('btnTestTap'); if (!b) return;
  if (state.net !== 'mainnet') b.classList.remove('hidden');
  // the label is its own span: the icon and the Testnet tag stay, and only the words change (they wrap inside the pill)
  const t = document.getElementById('btnTestTapText') || b;
  b.addEventListener('click', async () => {
    if (b.disabled) return;
    const label = t.textContent; b.disabled = true; b.classList.remove('tt-ok', 'tt-err'); b.classList.add('tt-busy');
    t.textContent = 'Asking your node…';
    try {
      await walletCore('wallet_faucet_drip', { amount_usdm: 25 });
      b.classList.add('tt-ok'); t.textContent = '25 test USDm on the way · next block';
      setTimeout(() => { if (document.getElementById('homeBalance')) renderBalance(); }, 4000);
    } catch (e) {
      b.classList.add('tt-err'); t.textContent = 'Not available right now: ' + String((e && e.message) || e).slice(0, 90);
    }
    b.classList.remove('tt-busy');
    setTimeout(() => { t.textContent = label; b.disabled = false; b.classList.remove('tt-ok', 'tt-err'); }, 12000);
  });
})();
async function showNodeStarting(foot, conn, session) {
  if (!session.startingSince) session.startingSince = Date.now();
  let text = 'starting your node…', color = 'var(--text-3)', title = '';
  if (Date.now() - session.startingSince > 55000) {
    try {
      const p = await walletCore('wallet_node_problem');
      if (p && p.running_from_image) {
        text = 'Move MoneroUSD Wallet into Applications, then open it again — your node runs only for this session from the disk image';
        color = 'var(--warn, #f5a623)';
      } else if (p && (p.refusal || p.autostart)) {
        text = 'Your node has not started: ' + String(p.refusal || p.autostart).slice(0, 160);
        color = 'var(--bad, #e5484d)'; title = String(p.refusal || p.autostart) + (p.log ? '\nLog: ' + p.log : '');
      } else {
        text = 'Your node is still starting — joining the network over Tor can take a few minutes';
      }
    } catch (_) { /* outside the app: keep the plain line */ }
  }
  if (!holdingCurrent(session)) return;
  foot.textContent = text; foot.style.color = color; foot.title = title;
  if (conn) { conn.textContent = text; conn.style.color = color; conn.title = title; }
}

// Refresh = a SOUND full re-scan (decap every served note locally, ignore clues) that heals any owned-set drift,
// then re-render the Wallet view. This is the "recover my full balance" action — it reseeds the incremental scan so
// the balance + Send's spendable gate reflect the complete on-chain truth, not just the fast clue-accelerated delta.
const _btnRefresh = document.getElementById('btnRefresh');
if (_btnRefresh) _btnRefresh.addEventListener('click', async () => {
  const sub = document.getElementById('homeBalanceSub');
  if (sub) sub.textContent = 'Re-scanning all your notes…';
  try { await walletCore('wallet_full_rescan'); } catch (_) { /* fall through — loadWallet still does the delta read */ }
  loadWallet();
});

// Send: prove + broadcast a real confidential PQ transfer from the user's own node.
// ⛔⛔⛔ A SEND BUTTON MUST NEVER FAIL SILENTLY — user 2026-08-10: "the send button does nothing and fails
// silently with no error warning. There should be a loud error."
//
// `doSend` sets visible red text on every early exit, so a press that produces NOTHING means either the
// handler was never entered or it threw before reaching a status write. Both looked identical from the
// outside: the user presses Send, nothing happens, and there is no way to tell a rejected payment from a
// broken button. That ambiguity cost this session several readings in both directions.
//
// Wrap the invocation so ANY throw — including one before `doSend` writes its first status — is reported in
// the UI and the console. This changes no payment logic and relaxes no gate; it only guarantees the button
// always says what happened.
const _btnSend = document.getElementById('btnSend');
if (_btnSend) {
  _btnSend.addEventListener('click', async () => {
    if (state.openingWallet || _btnSend.disabled || _btnSend.dataset.busy) return;
    const session = _activitySession;
    _btnSend.dataset.busy = '1';
    _btnSend.disabled = true;
    const st = document.getElementById('sendStatus');
    try {
      if (st) { st.className = 'send-status'; st.textContent = '◌ Send pressed — preparing…'; }
      console.log('[send] button pressed');
      await doSend();
    } catch (e) {
      if (session !== _activitySession) return;
      const msg = (e && (e.message || e)) || 'unknown error';
      console.error('[send] FAILED before completing:', e);
      if (st) { st.className = 'send-status err'; st.textContent = '✗ Send failed: ' + msg; }
    } finally {
      if (session === _activitySession) {
        delete _btnSend.dataset.busy;
        gateSendOnSpendable();
      }
    }
  });
} else {
  console.error('[send] ⛔ the Send button element is MISSING — no press can ever reach doSend');
}

// Stake: lock USDm into the stake pool to earn (broadcast-on-press, same WHIR carrier as Send).
const _btnStake = document.getElementById('btnStake');
if (_btnStake) _btnStake.addEventListener('click', doStake);
const _btnClaimReward = document.getElementById('btnClaimReward');
if (_btnClaimReward) _btnClaimReward.addEventListener('click', doClaim);
const _btnUnstake = document.getElementById('btnUnstake');
if (_btnUnstake) _btnUnstake.addEventListener('click', doUnstake);

// Bond: become a validator (broadcast-on-press, the WHIR bond carrier with the public-weight weld).
const _btnBond = document.getElementById('btnBond');
if (_btnBond) _btnBond.addEventListener('click', doBond);
const _btnBecomeValidator = document.getElementById('btnBecomeValidator');
if (_btnBecomeValidator) _btnBecomeValidator.addEventListener('click', doBecomeValidator);
const _keepAwakeToggle = document.getElementById('keepAwakeToggle');
if (_keepAwakeToggle) _keepAwakeToggle.addEventListener('click', toggleKeepAwake);

// Unbond: withdraw this wallet's validator bond weight (ML-DSA signed).
const _btnUnbond = document.getElementById('btnUnbond');
if (_btnUnbond) _btnUnbond.addEventListener('click', doUnbond);

// Governance: create a proposal (each proposal's Vote button is wired per-row in loadGovernance).
const _btnPropose = document.getElementById('btnPropose');
if (_btnPropose) {
  _btnPropose.addEventListener('click', () => reviewGovernance());
  document.getElementById('propKind').addEventListener('change', function () {
    const band = this.value === 'withdraw_fee_band';
    const value = document.getElementById('propValue'), ceiling = document.getElementById('propCeiling');
    value.value = ceiling.value = '';
    ceiling.hidden = !band;
    value.placeholder = band ? 'Floor (bps)' : 'New value, e.g. 64';
    value.setAttribute('aria-label', band ? 'Withdrawal fee floor in basis points' : 'New value');
  });
}

// USDm Pay: claim a @username handle mapped to this wallet's address.
const _btnClaimName = document.getElementById('btnClaimName');
if (_btnClaimName) _btnClaimName.addEventListener('click', doClaimName);
// ⭐ G7 — CREATE A #GROUP HANDLE (`wallet_register_dir`, kind group): a paid directory entry with a display name and a topic, priced by
// the chain before anything is signed (`wallet_dir_price` what=group) and shown in dollars; published like a @username (PENDING until
// the chain carries it, every node alike).
async function doClaimGroup() {
  const st = document.getElementById('groupStatus');
  const key = ((document.getElementById('groupInput') || {}).value || '').trim().replace(/^[#@]+/, '');
  const display = ((document.getElementById('groupDisplay') || {}).value || '').trim();
  const topic = ((document.getElementById('groupTopic') || {}).value || '').trim();
  if (!key) { st.className = 'send-status err'; st.textContent = 'Enter a group handle.'; return; }
  let chain;
  try { chain = await walletCore('wallet_dir_price', { what: 'group', key, display, topic }); }
  catch (e) { st.className = 'send-status err'; st.textContent = 'The price of publishing a group could not be read: ' + ((e && e.message) || e); return; }
  if (!(await confirmCost({ title: 'Create the group #' + key, confirmLabel: 'Create group',
    lines: [{ label: 'Chain fee to publish it', usd: Number(chain.usd), cost: true, detail: 'paid once, for the space the entry takes on every node' },
      { label: 'Network fee', usd: Number(chain.network_fee_usd), cost: true }],
    warning: 'The group #' + key + (display ? ' (' + display + ')' : '') + ' is published to the chain with its topic and stands for this wallet. It cannot be made private again.' }))) return;
  st.className = 'send-status'; st.textContent = 'Signing + publishing #' + key + '…';
  try {
    const r = await walletCore('wallet_register_dir', { kindGroup: true, key, display, topic });
    if (r && (r.result === 'REGISTERED' || r.result === 'UPDATED')) {
      st.className = 'send-status ok'; st.textContent = '✓ #' + key + ' is published.';
    } else if (r && r.result === 'PENDING') {
      st.className = 'send-status'; st.textContent = 'Group sent. #' + key + ' is published when the chain confirms it, usually within a few minutes.';
    } else {
      st.className = 'send-status err'; st.textContent = 'Not published: ' + ((r && (r.detail || r.result)) || 'the node did not take it');
    }
  } catch (e) { st.className = 'send-status err'; st.textContent = 'Not published: ' + (e && (e.message || e)); }
}
const _btnClaimGroup = document.getElementById('btnClaimGroup');
if (_btnClaimGroup) _btnClaimGroup.addEventListener('click', doClaimGroup);

// Copy the receive address.
const _btnCopyAddr = document.getElementById('btnCopyAddr');
if (_btnCopyAddr) _btnCopyAddr.addEventListener('click', async () => {
  const addr = document.getElementById('homeAddress').textContent || '';
  try { await navigator.clipboard.writeText(addr); _btnCopyAddr.textContent = 'Copied ✓'; setTimeout(() => { _btnCopyAddr.textContent = 'Copy address'; }, 1200); } catch (_) {}
});

// POS: mint the tap-to-pay charge; the Cancel button returns the terminal to amount-entry (stops the monitor).
const _btnRequest = document.getElementById('btnRequest');
if (_btnRequest) _btnRequest.addEventListener('click', doRequest);

// ── Apple-Pay-style "Pay in person": the SAME #debitCard FLIP-moves (First-Last-Invert-Play) from its slot on the
// Pay page to center screen over a wallet-dimmed backdrop, shows the NFC "hold near reader" prompt, and the buyer
// just does Face ID + holds near the merchant's reader. No charge-code box — pure tap-to-pay. Cancel FLIPs it back. ──
let _cardHome = null; // { parent, next } — where #debitCard lives when it is NOT presented
let _presenting = false; // re-entrancy guard: ignore repeat "Pay in person" clicks while the card is already presented
let _tapPayToken = 0;     // supersedes an in-flight await-charge poll on cancel / new present
// `onDone` runs when the flight finishes. Use it for anything that PAINTS — see `presentCard`: turning on a
// backdrop-filter mid-flight is what made this animation stutter.
function _flip(el, mutate, ms, onDone) {
  const first = el.getBoundingClientRect();
  mutate(); // move the element to its new home in the DOM
  const last = el.getBoundingClientRect();
  const dx = first.left - last.left, dy = first.top - last.top;
  const sx = last.width ? first.width / last.width : 1, sy = last.height ? first.height / last.height : 1;
  el.style.transformOrigin = 'top left';
  el.style.transition = 'none';
  // Give the card its OWN compositor layer for the flight, so the browser animates it by moving a finished
  // texture instead of re-rasterizing the gradients, borders and shadows on every frame. Cleared in `done`
  // — a permanent will-change costs memory and defeats the point.
  el.style.willChange = 'transform';
  el.style.transform = 'translate(' + dx + 'px,' + dy + 'px) scale(' + sx + ',' + sy + ')'; // invert to the old spot
  el.getBoundingClientRect(); // force reflow to commit the inverted start
  const dur = ms || 440;
  el.style.transition = 'transform ' + dur + 'ms cubic-bezier(.34,.08,.2,1)';
  el.style.transform = ''; // play → animates from the old spot to the new one
  let finished = false;
  const done = () => {
    if (finished) return;
    finished = true;
    clearTimeout(guard);
    el.style.transition = ''; el.style.transformOrigin = ''; el.style.willChange = '';
    el.removeEventListener('transitionend', done);
    if (onDone) onDone();
  };
  // ⛔ transitionend DOES NOT FIRE when there is nothing to animate (the card already in place ⇒ dx/dy 0 and
  // scale 1). Without this guard `onDone` would never run, so the NFC panel would never appear and the tap
  // flow would hang with the card lifted — a dead screen, not a slow one. Always finish.
  const guard = setTimeout(done, dur + 90);
  el.addEventListener('transitionend', done);
}
function presentCard() {
  const card = document.getElementById('debitCard'), overlay = document.getElementById('payOverlay'), slot = document.getElementById('payCardSlot');
  if (!card || !overlay || !slot) return;
  _presenting = true;
  if (!_cardHome) _cardHome = { parent: card.parentNode, next: card.nextSibling };
  overlay.hidden = false;
  requestAnimationFrame(() => overlay.classList.add('show')); // fade the wallet-dimmed backdrop in
  // ⛔⛔⛔ THE PAINT WORK WAITS FOR THE CARD TO LAND. `dc-ready` reveals `.dc-nfc`, which carries a
  // `backdrop-filter: blur(3px)`, and adds a 70px shadow plus a 44px glow. Applying that at frame 0 meant the
  // browser re-computed a blur against a backdrop that was being SCALED on every one of the ~26 frames of the
  // lift, and repainted two large shadows with it — so a transform that should be pure compositor work became
  // per-frame rasterization, and the lift visibly stuttered. Deferring it costs nothing visually (the card is
  // still travelling; there is nothing to read yet) and makes the flight a texture move.
  // The guard matters: Cancel / Escape during the ~440ms flight runs `dismissCard`, which flies the card home
  // — and this callback would still fire afterwards and light the NFC panel up on a card sitting back in its
  // slot. Only reveal it if we are still presenting.
  _flip(card, () => { slot.appendChild(card); }, 440, () => {
    if (_presenting) card.classList.add('dc-ready');
  });
}
function dismissCard() {
  const card = document.getElementById('debitCard'), overlay = document.getElementById('payOverlay');
  if (!card || !overlay) return;
  _presenting = false;
  _tapPayToken++; // abort any in-flight await-charge poll
  overlay.classList.remove('show'); // fade the backdrop out
  if (_cardHome) {
    _flip(card, () => {
      card.classList.remove('dc-ready', 'dc-paid');
      if (_cardHome.next && _cardHome.next.parentNode === _cardHome.parent) _cardHome.parent.insertBefore(card, _cardHome.next);
      else _cardHome.parent.appendChild(card); // card seamlessly moves back to its place on the Pay page
    });
  }
  const nfcLabel = document.getElementById('dcNfcLabel'), nfcSub = document.getElementById('dcNfcSub');
  if (nfcLabel) nfcLabel.textContent = 'Hold near reader';
  if (nfcSub) nfcSub.textContent = 'Face ID ✓ · post-quantum';
  setTimeout(() => { overlay.hidden = true; }, 380);
}

// The buyer "held near the reader": the charge arrives ONLY over the REAL MoneroPay BLE radio
// (moneropay_ble_pay_nearby: scan → RSSI range-gate → ML-KEM handshake → open the sealed charge), then a REAL
// wallet_pos_pay broadcast (verify_pos_charge fail-closed → wallet_send WHIR carrier → /submit_pq_tx). There is NO
// same-device charge store and NO fallback — the tap completes over the radio or it fails honestly.
async function awaitAndPayCharge(setMsg) {
  const token = ++_tapPayToken;
  let charge = null, distCm = null;
  setMsg('', 'Hold near the reader…');
  try {
    const r = await walletCore('moneropay_ble_pay_nearby', { timeout_secs: 18 });
    if (token !== _tapPayToken) return;
    if (r && r.charge) { charge = r.charge; distCm = (r.distance_cm != null) ? Math.round(r.distance_cm) : null; }
  } catch (e) {
    // NO FALLBACK: surface the real reason the tap didn't reach a merchant over BLE (out of tap range / no merchant
    // advertising / Bluetooth off) and STOP — never a shortcut that reports paid without the radio carrying the charge.
    if (token !== _tapPayToken) return;
    setMsg('err', '' + ((e && e.message) || e));
    return;
  }
  if (token !== _tapPayToken) return;
  if (!charge) {
    setMsg('', 'No MoneroUSD reader in tap range — start a charge on a nearby wallet and hold them together. Or Cancel.');
    return;
  }
  setMsg('', '◌ Merchant found' + (distCm != null ? ' · ' + distCm + ' cm' : '') + ' — verifying…');
  // Read available cash before the verified charge can reserve a note.
  const balance = await walletCore('wallet_balance').catch(() => null);
  if (token !== _tapPayToken || state.openingWallet) return;
  if (!verifiedHomeRead(balance)) return setMsg('err', 'Could not verify the balance. Nothing was sent.');
  let verified = null;
  try { verified = await walletCore('wallet_pos_verify_charge', { charge }); } // ML-DSA-65 charge check first, fail-closed
  catch (e) { if (token === _tapPayToken) setMsg('err', 'Charge verification failed. Nothing was sent.'); return; }
  if (token !== _tapPayToken) return;
  // A signed amount, a submitted payment and a merchant's final receipt
  // are different observations. The payer's command reports submission.
  const matches = reply => reply?.amount_atomic === charge.amount_atomic &&
    reply.amount_usdm === charge.amount_atomic / 1e8 && reply.to === charge.address &&
    reply.charge_id === charge.nonce;
  if (!livePosCharge(charge) || verified?.verified !== true || !matches(verified)) {
    setMsg('err', 'The merchant or amount could not be verified. Nothing was sent.');
    return;
  }
  const units = verified.amount_atomic, display = posAmountText(units);
  const current = () => token === _tapPayToken && !state.openingWallet;
  let quote;
  try {
    quote = await quotedAssetFee(balance, 'USDM', units, verified);
    if (!current()) return;
    if (!Number.isSafeInteger(units + quote.max_fee_atomic) || units + quote.max_fee_atomic > balance.atomic)
      throw Error('Insufficient balance');
  } catch (_) {
    if (current()) setMsg('err', 'Could not verify the balance and network fee. Nothing was sent.');
    return;
  }
  const stillValid = () => livePosCharge(charge) && matches(verified);
  if (!stillValid()) return setMsg('err', 'Charge expired or changed. Nothing was sent.');
  const approved = await confirmCost({ title: 'Pay $' + display + ' in person', confirmLabel: 'Pay',
    lines: [{ label: 'You pay the merchant', usdAtomic: units, exact: true, detail: display + ' USDm to ' + shortAddr(verified.to) },
      { label: 'Network fee quote', usdAtomic: quote.max_fee_atomic, exact: true,
        detail: quote.pieces > 1 ? quote.pieces + ' notes at ' + usdExactText(NETWORK_FEE_USD) + ' each' : '' },
      { label: 'Quoted total', usdAtomic: units + quote.max_fee_atomic, exact: true }],
    warning: WARN_IRREVERSIBLE });
  if (!current()) return;
  if (!approved) return setMsg('', 'Payment cancelled. Nothing was sent.');
  if (!stillValid()) return setMsg('err', 'Charge expired or changed. Nothing was sent.');
  setMsg('', 'Submitting ' + display + ' USDm…');
  const uncertain = () => setMsg('err', 'Payment status uncertain. Check with the merchant before trying again.');
  try {
    const r = await walletCore('wallet_pos_pay', { charge, max_fee_atomic: quote.max_fee_atomic });
    if (!current()) return;
    if (r?.paid !== true || !matches(r) || r.pieces !== quote.pieces ||
        r.fee_atomic !== quote.max_fee_atomic || r.total_atomic !== units + r.fee_atomic) return uncertain();
    const label = document.getElementById('dcNfcLabel'), sub = document.getElementById('dcNfcSub');
    if (label) label.textContent = 'Submitted';
    if (sub) sub.textContent = display + ' USDm · confirmation pending';
    setMsg('', 'Submitted ' + display + ' USDm + ' + posAmountText(r.fee_atomic) +
      ' fee · ' + posAmountText(r.total_atomic) + ' USDm total · merchant confirmation pending.');
    renderBalanceLater();
  } catch (_) {
    if (current()) uncertain();
  }
}

// "Pay in person" pressed: present the card (Apple-Pay lift to center) + take Face ID, then wait-for-tap + settle.
// Fail-closed: a declined Face ID moves the card back, nothing withdraws.
async function doTapStart() {
  if (_presenting) return; // already presenting — ignore repeat taps so prompts never stack + brick the UI
  const startBtn = document.getElementById('btnTapStart');
  const nfcLabel = document.getElementById('dcNfcLabel'), nfcSub = document.getElementById('dcNfcSub');
  const card = document.getElementById('debitCard');
  const msg = document.getElementById('payMsg');
  const setMsg = (cls, txt) => { if (msg) { msg.className = 'pay-msg' + (cls ? ' ' + cls : ''); msg.textContent = txt || ''; } };
  if (startBtn) startBtn.disabled = true;
  setMsg('', '');
  if (card) card.classList.remove('dc-paid');
  presentCard();
  const presentation = _tapPayToken;
  if (nfcLabel) nfcLabel.textContent = 'Authorizing…';
  if (nfcSub) nfcSub.textContent = 'Face ID · post-quantum';
  // ⛔ LET THE LIFT COMMIT BEFORE ANY AWAIT. Two rAFs is the yield that guarantees a COMMITTED frame:
  // the first fires before the upcoming paint, the second only after that paint has gone out. Once the
  // transform transition is committed it runs on the COMPOSITOR, so the card is already in motion by the
  // time the authorization prompt appears over it.
  //
  // This is belt-and-braces now, not the fix. The real defect was on the Rust side: `wallet_biometric_auth`
  // and `moneropay_ble_pay_nearby` were SYNCHRONOUS #[tauri::command]s, and a synchronous Tauri command
  // runs on the MAIN THREAD — the thread that renders this webview. The DOM was mutated and the thread
  // then froze before the browser painted a single frame, so nothing moved at all and the card SNAPPED
  // into place once the call returned. No amount of making the animation cheaper could have fixed that:
  // there was no animation, there was a freeze. Both commands are now `async fn` + `spawn_blocking`, so
  // the main thread stays free for the whole tap flow — through the prompt AND through the BLE scan,
  // which is where the user reported the lag.
  await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  if (!_presenting || presentation !== _tapPayToken) {
    if (startBtn) startBtn.disabled = false;
    return;
  }
  // ⛔ DB-373 — NO PROMPT HERE. The approval is the core's: `wallet_pos_pay` verifies the merchant's signed charge and
  // THEN asks Face ID / Touch ID with the VERIFIED amount and merchant — the user approves the charge itself, not "a
  // tap". A pre-tap prompt in this page gated only this page; any script reaching `invoke` paid unprompted.
  if (startBtn) startBtn.disabled = false;
  if (nfcLabel) nfcLabel.textContent = 'Hold near reader';
  if (nfcSub) nfcSub.textContent = 'You approve the amount next · post-quantum';
  awaitAndPayCharge(setMsg);
}
const _btnTapStart = document.getElementById('btnTapStart');
if (_btnTapStart) _btnTapStart.addEventListener('click', doTapStart);
const _btnPayCancel = document.getElementById('btnPayCancel');
if (_btnPayCancel) _btnPayCancel.addEventListener('click', () => dismissCard());
// Safety escapes so the present overlay can NEVER brick the app: click the dimmed backdrop (outside the card) or
// press Escape to slide the card back and release input. (The Cancel button + a cancelled Face ID also dismiss.)
const _payOverlayEl = document.getElementById('payOverlay');
if (_payOverlayEl) _payOverlayEl.addEventListener('click', (ev) => { if (ev.target === _payOverlayEl && _presenting) dismissCard(); });
document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && _presenting) dismissCard(); });

// ── MERCHANT product catalog (POS) — merchant-local + persisted, so the POS runs autonomously. Add items + prices
// once; tap an item to add its price to the running sale; Charge sends the buyer the exact total (the confidential
// part is the ML-DSA-signed charge). Stored in localStorage — the merchant's own product list, not a chain asset.
const POS_CAT_KEY = 'musd.pos.catalog.v1';
let posCartAtomic = 0;
function posProductLabel(price) {
  const units = paymentUnits(String(price));
  return units ? posAmountText(units) + ' USDm' : 'Price unavailable';
}
function loadPosCatalog() { try { const a = JSON.parse(localStorage.getItem(POS_CAT_KEY) || '[]'); return Array.isArray(a) ? a : []; } catch (_) { return []; } }
function savePosCatalog(list) { try { localStorage.setItem(POS_CAT_KEY, JSON.stringify(list)); } catch (_) {} }
function renderPosProducts() {
  const grid = document.getElementById('posProducts');
  if (!grid) return;
  const list = loadPosCatalog();
  grid.innerHTML = list.map((p, i) =>
    '<div class="pos-product" data-i="' + Number(i) + '" title="' + escapeHtml(p.name) + '"><span class="pp-del" data-del="' + Number(i) + '" title="Remove">×</span>' +
    (p.img ? '<img class="pp-img" src="' + escapeHtml(p.img) + '" alt="">' : '<span class="pp-img pp-img-ph" aria-hidden="true"></span>') +
    '<span class="pp-name">' + escapeHtml(p.name) + '</span>' +
    '<span class="pp-price">' + posProductLabel(p.price) + '</span></div>'
  ).join('');
  const empty = document.getElementById('posCatEmpty');
  if (empty) empty.hidden = list.length > 0;
}
function setPosCart(total, manual = false) {
  const note = document.getElementById('posEntryError');
  const text = total ? potDecimal(total) : '';
  if (total && (!Number.isSafeInteger(total) || paymentUnits(text) !== total)) {
    note.textContent = 'This total cannot be charged exactly. The item was not added.';
    note.hidden = false;
    return;
  }
  note.hidden = true;
  posCartAtomic = total;
  const cart = document.getElementById('posCart'), tot = document.getElementById('posCartTotal'), amt = document.getElementById('reqAmount');
  if (tot) tot.textContent = posAmountText(total) + ' USDm';
  if (cart) cart.hidden = total === 0;
  if (amt && !manual) amt.value = text;
  const preview = document.getElementById('posFeePreview'), amount = paymentUnits(amt.value);
  const terms = amount && posSaleTerms(amount);
  preview.hidden = !terms;
  preview.textContent = terms ? 'Merchant fee ' + terms.fee + ' · Net after weekly fee ' + terms.net : '';
}
// Downscale a chosen image to a small JPEG thumbnail (data URL) so localStorage stays light even with many products.
function downscaleImage(file, max, cb) {
  try {
    const img = new Image(), url = URL.createObjectURL(file);
    img.onload = () => {
      let w = img.width || 1, h = img.height || 1;
      const s = Math.min(1, max / Math.max(w, h)); w = Math.max(1, Math.round(w * s)); h = Math.max(1, Math.round(h * s));
      const c = document.createElement('canvas'); c.width = w; c.height = h;
      const ctx = c.getContext('2d'); if (ctx) ctx.drawImage(img, 0, 0, w, h);
      let out = ''; try { out = c.toDataURL('image/jpeg', 0.82); } catch (_) { out = ''; }
      URL.revokeObjectURL(url); cb(out);
    };
    img.onerror = () => { URL.revokeObjectURL(url); cb(''); };
    img.src = url;
  } catch (_) { cb(''); }
}
function wirePosCatalog() {
  renderPosProducts();
  let pendingPhoto = ''; // thumbnail data URL for the product currently being added
  const prevImg = document.getElementById('posAddPhotoPreview'), plus = document.getElementById('posAddPhotoPlus');
  const resetPhoto = () => { pendingPhoto = ''; if (prevImg) { prevImg.src = ''; prevImg.hidden = true; } if (plus) plus.hidden = false; };
  const toggle = document.getElementById('btnPosAddToggle'), row = document.getElementById('posAddRow');
  if (toggle && row && !toggle.dataset.w) { toggle.dataset.w = '1'; toggle.addEventListener('click', () => { row.hidden = !row.hidden; const n = document.getElementById('posAddName'); if (!row.hidden && n) n.focus(); }); }
  // Photo picker: click the tile → open the hidden file input → downscale + preview the thumbnail.
  const photoBtn = document.getElementById('btnPosAddPhoto'), photoFile = document.getElementById('posAddPhotoFile');
  if (photoBtn && photoFile && !photoBtn.dataset.w) { photoBtn.dataset.w = '1';
    photoBtn.addEventListener('click', () => photoFile.click());
    photoFile.addEventListener('change', () => {
      const f = photoFile.files && photoFile.files[0]; if (!f) return;
      downscaleImage(f, 240, (dataUrl) => { pendingPhoto = dataUrl || ''; if (dataUrl && prevImg) { prevImg.src = dataUrl; prevImg.hidden = false; } if (dataUrl && plus) plus.hidden = true; });
      photoFile.value = '';
    });
  }
  const addBtn = document.getElementById('btnPosAdd');
  if (addBtn && !addBtn.dataset.w) { addBtn.dataset.w = '1'; addBtn.addEventListener('click', () => {
    const n = document.getElementById('posAddName'), pr = document.getElementById('posAddPrice');
    const name = ((n && n.value) || '').trim(), price = paymentUnits(pr?.value || '');
    if (!name) { if (n) n.focus(); return; }
    if (!price) {
      const note = document.getElementById('posEntryError');
      note.textContent = 'Enter a positive product price with up to eight decimal places.';
      note.hidden = false;
      pr?.focus();
      return;
    }
    document.getElementById('posEntryError').hidden = true;
    const list = loadPosCatalog(); list.push({ name: name.slice(0, 40), price: potDecimal(price), img: pendingPhoto || '' });
    savePosCatalog(list);
    if (n) n.value = ''; if (pr) pr.value = ''; resetPhoto(); renderPosProducts(); if (n) n.focus();
  }); }
  const grid = document.getElementById('posProducts');
  if (grid && !grid.dataset.w) { grid.dataset.w = '1'; grid.addEventListener('click', (ev) => {
    const del = ev.target.closest('.pp-del');
    if (del) { const i = Number(del.getAttribute('data-del')); const list = loadPosCatalog(); if (i >= 0 && i < list.length) { list.splice(i, 1); savePosCatalog(list); renderPosProducts(); } ev.stopPropagation(); return; }
    const tile = ev.target.closest('.pos-product');
    if (tile) {
      const p = loadPosCatalog()[Number(tile.getAttribute('data-i'))];
      const units = paymentUnits(String(p?.price));
      if (units) setPosCart(posCartAtomic + units);
    }
  }); }
  const clr = document.getElementById('btnPosCartClear');
  if (clr && !clr.dataset.w) { clr.dataset.w = '1'; clr.addEventListener('click', () => setPosCart(0)); }
}
wirePosCatalog();
document.getElementById('reqAmount')?.addEventListener('input', () => setPosCart(0, true));
const _btnPosCancel = document.getElementById('btnPosCancel');
if (_btnPosCancel) _btnPosCancel.addEventListener('click', () => { posReset(); const a = document.getElementById('reqAmount'); if (a) a.focus(); });
// §17.6 (lane funds-brb33): what the balance says is still CONFIRMING (owned, its member leg not ready) and when it is ready —
// shown beside any refusal and on the Send button, so no press can fail on a note the chain has not folded yet.
function confirmingNote(b) {
  const c = Number((b && b.confirming_usdm) || 0);
  if (!(c > 0)) return '';
  return ' ' + c.toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' USDm is confirming — ' + String((b && b.pending_reason) || 'ready once the chain folds it') + '.';
}
// The button and both balance displays follow the same ordered response.
// No remembered balance survives a logout or a newer read. A refresh never
// submits a payment or reopens a button held by the current confirmation.
function usdSendHold(amount, b) {
  if (!verifiedHomeRead(b)) return 'Checking spendable balance…';
  if (amount <= b.usdm) return '';
  return b.usdm.toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' USDm spendable now.' + confirmingNote(b);
}
function paintSendGate(b) {
  const btn = document.getElementById('btnSend');
  if (!btn || btn.dataset.busy) return;
  const amount = parseFloat(document.getElementById('sendAmount')?.value);
  const asset = document.getElementById('sendAsset')?.value || 'USDm';
  const cash = amount > 0 && asset !== 'SAT' && !asset.startsWith('tag:');
  const hold = cash ? usdSendHold(amount, b) : '';
  btn.disabled = !!hold;
  const st = document.getElementById('sendStatus');
  if (st && (!st.textContent || st.textContent === st.dataset.balanceHint)) {
    st.className = 'send-status';
    st.textContent = hold;
    st.dataset.balanceHint = hold;
  }
  return cash;
}
function gateSendOnSpendable() {
  if (paintSendGate(null)) return renderUsdBalance();
}
const _sendAmountEl = document.getElementById('sendAmount');
if (_sendAmountEl) _sendAmountEl.addEventListener('input', () => { _paymentRevision++; gateSendOnSpendable(); });
document.getElementById('sendTo')?.addEventListener('input', () => { _paymentRevision++; });
// AMOUNT-BOX: the Send page's box follows the asset picked — USDm (already dollars: no flip) or SAT (a dollar flip at its last price)
function setSendAsset() {
  const sel = document.getElementById('sendAsset'), f = document.getElementById('sendAmountField');
  _paymentRevision++;
  const opt = sel.selectedOptions[0];
  const tag = sel.value.startsWith('tag:') ? sel.value.slice(4) : '';
  const nft = !!opt?.dataset.nft;
  const t = tag ? (opt.dataset.symbol || 'asset') : sel.value === 'SAT' ? 'SAT' : 'USDm';
  if (tag) f.dataset.tag = tag; else delete f.dataset.tag;
  f.dataset.ticker = t;
  f.classList.toggle('amt-nft', nft);
  f.classList.toggle('amt-dollars', !tag && t === 'USDm');
  const coin = f.querySelector('.amt-coin');
  coin.readOnly = nft;
  coin.value = nft ? '1' : '';
  f.querySelector('.amt-usd').value = '';
  f.querySelector('.amt-flip').hidden = !!tag || t === 'USDm';
  f.querySelector('.amt-avail').dataset.max = '';
  amtSetMode(f, 'coin');
  return f;
}
document.getElementById('sendAsset')?.addEventListener('change', () => {
  const f = setSendAsset();
  if (!f.dataset.tag && f.dataset.ticker === 'SAT') amtPrice('SAT').then(() => amtAlt(f));
  amtAvail(f);
  gateSendOnSpendable();
});
const _sendTo = document.getElementById('sendTo');
_sendTo?.addEventListener('input', event => {
  // A keyboard can still be entering the address after the scheme.
  if (event.inputType !== 'insertText' || event.data?.length !== 1) applyPayUri(true);
});
_sendTo?.addEventListener('change', () => applyPayUri(true));

// Settings: the SOUND authoritative "verify all funds" scan — decapsulates EVERY served note locally,
// clue-independent, so no corrupted or withheld detection clue (from a sender or a node) can hide a note you own.
// This is the completeness backstop for the fast clue-accelerated everyday balance; O(served), so it runs on press.
async function doVerifyFunds() {
  const btn = document.getElementById('btnVerifyFunds');
  const out = document.getElementById('verifyFundsOut');
  if (!btn || !out) return;
  if (btn.dataset.busy === '1') return; // re-entry guard while the scan is running
  const label = btn.textContent;
  btn.dataset.busy = '1'; btn.textContent = 'Scanning every note…';
  out.style.display = 'block';
  out.textContent = 'Decapsulating all served notes locally (clue-independent)…';
  try {
    const r = await walletCore('wallet_full_rescan');
    const usdm = (r && r.usdm != null) ? Number(r.usdm) : 0;
    const owned = (r && r.owned_notes != null) ? r.owned_notes : 0;
    const scanned = (r && r.scanned_notes != null) ? r.scanned_notes : 0;
    out.textContent = 'Authoritative balance: ' +
      usdm.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 8 }) + ' USDm\n' +
      owned + ' owned note(s) recovered · ' + scanned + ' served note(s) scanned · clue-independent';
  } catch (e) {
    out.textContent = 'Verify failed: ' + (e && e.message ? e.message : e);
  } finally {
    btn.dataset.busy = ''; btn.textContent = label;
  }
}
const _btnVerifyFunds = document.getElementById('btnVerifyFunds');
if (_btnVerifyFunds) _btnVerifyFunds.addEventListener('click', doVerifyFunds);

// --- Logout / Lock: the ONE real session-end. `wallet_lock` WIPES the in-process PQ keys in the
//     Rust core (WALLET + SCAN cleared, birth reset), so nothing sensitive survives in memory. Then
//     stop the home live-mirror poll and return to welcome — where the node-status poll resumes (the
//     node keeps running; the wallet auto-manages it — only YOUR keys leave). Both the sidebar
//     "Logout" and the Settings "Lock wallet" button call this ONE path. ---
async function logoutWallet() {
  resetWalletSessionState();
  { const bx = document.getElementById('viewSeedBox'); if (bx) { bx.classList.add('hidden'); bx.textContent = ''; } const bt = document.getElementById('btnViewSeed'); if (bt) bt.textContent = 'View recovery seed'; }
  try { await walletCore('wallet_lock'); } catch (_) {}
  showScreen('screen-welcome');
  offerSavedWallets(); // MANY SEEDS: the welcome screen lists every wallet saved here, the one just locked included
  probeNode();
}
const _btnLogout = document.getElementById('btnLogout');
if (_btnLogout) _btnLogout.addEventListener('click', logoutWallet);
// ⭐ MANY SEEDS, ANY DEVICE — Settings → Wallets on this device: each saved wallet with its name and short address; the open one
// says so, every other opens in one tap (the core locks the open one first, so nothing of its session carries over); Rename keeps a
// name on this device only; Remove from this device deletes only the saved phrase here, after a plain warning that its money stays
// on the chain and comes back with its 24 words. Add another wallet locks this one and goes to Create / Restore.
async function renderWalletsList() {
  const el = document.getElementById('walletsList'); if (!el) return;
  let r = null;
  try { r = await walletCore('wallet_saved'); } catch (_) { r = null; }
  const ws = (r && r.wallets) || [];
  const openId = (r && r.open) || null;
  el.innerHTML = '';
  for (const w of ws) {
    const row = document.createElement('div'); row.className = 'settings-row wallet-row'; row.dataset.id = w.id;
    const isOpen = w.id === openId;
    row.innerHTML = '<span class="wallet-name"><b>' + escapeHtml(walletName(w)) + '</b> <span style="opacity:.7">' + escapeHtml(String(w.address_short || '')) + '…</span>' + (isOpen ? ' <span class="chip-note">open now</span>' : '') + '</span>' +
      '<span class="wallet-actions">' + (isOpen ? '' : '<button type="button" class="chip" data-w-open>Open</button>') +
      '<button type="button" class="chip" data-w-rename>Rename</button><button type="button" class="chip" data-w-forget>Remove</button></span>';
    const openB = row.querySelector('[data-w-open]');
    if (openB) openB.onclick = () => openSavedWallet(w.id, null);
    // Rename: an inline field (the app's webview does not promise window.prompt), saved on Enter or Save
    row.querySelector('[data-w-rename]').onclick = () => {
      const nameEl = row.querySelector('.wallet-name');
      nameEl.innerHTML = '<input class="amt-input wallet-label-input" maxlength="40" placeholder="A name, kept on this device only"> <button type="button" class="chip" data-w-save>Save</button>';
      const inp = nameEl.querySelector('input'); inp.value = w.label || ''; inp.focus();
      const save = async () => { try { await walletCore('wallet_label', { id: w.id, label: inp.value }); } catch (_) {} renderWalletsList(); offerSavedWallets(); };
      nameEl.querySelector('[data-w-save]').onclick = save;
      inp.onkeydown = (e) => { if (e.key === 'Enter') save(); };
    };
    row.querySelector('[data-w-forget]').onclick = async () => {
      if (!(await confirmCost({ title: 'Remove ' + walletName(w) + ' from this device?', confirmLabel: 'Remove from this device', lines: [],
        warning: 'This deletes only the copy of its 24 words saved on this device. Its money stays on the chain: anyone with its 24 words opens it again, here or on any device. Without its 24 words written down, you cannot get this wallet back.' }))) return;
      try { await walletCore('wallet_forget', { id: w.id }); } catch (e) { const n = row.querySelector('.wallet-name'); if (n) n.textContent = 'Not removed: ' + String((e && e.message) || e); return; }
      for (const net of ['testnet', 'mainnet']) for (const { id } of COIN_SHELF) {
        const key = heldKey(id, { owner:w.id, net });
        if (key) try { localStorage.removeItem(key); } catch (_) {}
      }
      if (isOpen) { await logoutWallet(); return; }
      renderWalletsList(); offerSavedWallets();
    };
    el.appendChild(row);
  }
}
const _btnAddWallet = document.getElementById('btnAddWallet');
if (_btnAddWallet) _btnAddWallet.addEventListener('click', logoutWallet);
// ⭐ VIEW SEED (Settings): session-gated reveal of the persisted recovery phrase, for users who
// forgot/lost it. Two clicks (arm + confirm) so a stray tap never exposes it; select-all styling so
// it copies in one gesture; hidden again on Lock. cons: visible to anyone at the unlocked screen —
// the accepted device-possession model, and why Lock wallet clears it.
const _btnViewSeed = document.getElementById('btnViewSeed');
if (_btnViewSeed) _btnViewSeed.addEventListener('click', async () => {
  const box = document.getElementById('viewSeedBox');
  if (!box) return;
  if (!box.classList.contains('hidden')) { box.classList.add('hidden'); box.textContent = ''; _btnViewSeed.textContent = 'View recovery seed'; const cv = document.getElementById('btnCopyViewSeed'); if (cv) { cv.classList.add('hidden'); cv.dataset.seed = ''; } return; }
  if (_btnViewSeed.dataset.armed !== '1') { _btnViewSeed.dataset.armed = '1'; _btnViewSeed.textContent = 'Tap again to reveal (anyone at this screen will see it)'; setTimeout(() => { _btnViewSeed.dataset.armed = '0'; if (box.classList.contains('hidden')) _btnViewSeed.textContent = 'View recovery seed'; }, 5000); return; }
  _btnViewSeed.dataset.armed = '0';
  try {
    const r = await walletCore('wallet_view_seed');
    box.textContent = r.seed + (r.master_key ? '\n\nMaster key (restores the same wallet; a typo is refused by its checksum):\n' + r.master_key : '');
    box.classList.remove('hidden');
    const cv = document.getElementById('btnCopyViewSeed');
    if (cv) { cv.dataset.seed = r.seed || ''; cv.textContent = 'Copy seed'; cv.classList.remove('hidden'); }
    _btnViewSeed.textContent = 'Hide recovery seed';
  } catch (e) { box.textContent = String(e); box.classList.remove('hidden'); }
});
const _btnLock = document.getElementById('btnLock');
if (_btnLock) _btnLock.addEventListener('click', logoutWallet);

// On launch, guarantee exactly one node is up — reuse a running one, else start one — then show
// live status. This is the auto-node-management the wallet owns ("the wallet IS a node"); node
// start is seconds by construction (RPC binds immediately; O(1) frontier startup).
async function initNode() {
  // Start the LIVE status poll immediately (t=0) so the welcome screen shows "Starting your node…/Connected"
  // from the first frame — never gated behind ensure_node. On iOS ensure_node returns fast now (non-blocking
  // Tor bring-up), so this ordering also keeps the UI responsive while the onion circuit warms up in the bg.
  probeNode();
  if (IN_TAURI) {
    const t0 = performance.now();
    try {
      const r = await walletCore('ensure_node');
      console.log('[node] ensure_node ' + Math.round(performance.now() - t0) + 'ms', r);
    } catch (e) {
      console.warn('[node] ensure_node failed:', e);
    }
    probeNode(); // re-probe once the node/onion path is (or is becoming) ready
  }
}
initNode();
