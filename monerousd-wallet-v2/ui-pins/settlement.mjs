// The driver keeps receipts in its own process. Return decisions, never wallet identities or transaction data.
const units = n => Number.isSafeInteger(n) && n >= 0;
const accepted = r => !!r && !Object.hasOwn(r,'error') && (!Object.hasOwn(r,'ok') || r.ok === true);
const confirmedRead = row => accepted(row) && !Object.hasOwn(row,'reason') &&
  (!Object.hasOwn(row,'verdict_reason') || row.verdict_reason==='') &&
  (!Object.hasOwn(row,'queued') || row.queued===false) && (!Object.hasOwn(row,'status') || row.status==='OK');

// Only outputs matched to a carry receipt and still final on this scan
// can fund the recovery check. Unrelated SAT rewards do not count.
export function recoveredSat(balance, amount) {
  const required = networkUnits('sat', amount);
  const tags = Object.keys(balance?.asset_units || {}).filter(k => balance.asset_units[k] === 'SAT');
  if (!required || tags.length !== 1 || !/^[0-9a-f]{48}$/.test(tags[0])) return false;
  const recovered = balance.final_carry_atomic?.[tags[0]], held = balance.assets_atomic?.[tags[0]];
  return units(recovered) && units(held) && recovered <= held && BigInt(recovered) >= BigInt(required);
}

// A resumed wallet can have ordinary SAT as well. Record the subset
// backed by final replacement receipts before the single payment.
export function carryOpening(b, terms, amount) {
  if (!terms || !recoveredSat(b, amount)) return null;
  const { tag, principal, fee, cash } = terms;
  if (typeof tag !== 'string' || b.asset_units[tag] !== 'SAT' ||
      !units(principal) || !principal || String(principal) !== networkUnits('sat', amount) ||
      !units(fee) || !fee || !finalCash(b, cash) || fee > cash ||
      b.max_send_atomic?.[tag] !== b.assets_atomic[tag]) return null;
  return { tag, principal, cash, fee, pieces: 1, opening: b.assets_atomic[tag], recovered: b.final_carry_atomic[tag] };
}

// A spent replacement leaves the set in full. Its change is a new
// post-upgrade note. Null means the wallet could not read its receipts.
export function carryDebit(b, t) {
  if (!t || !finalCash(b, t.cash - t.fee)) return false;
  const value = map => {
    if (!map || typeof map !== 'object' || Array.isArray(map)) return null;
    return Object.hasOwn(map, t.tag) ? map[t.tag] : 0;
  };
  const change = t.opening - t.principal, remaining = value(b.final_carry_atomic);
  return units(change) && value(b.assets_atomic) === change && value(b.max_send_atomic) === change &&
    units(remaining) && remaining <= t.recovered - t.principal;
}

// Compare the visible offer with the wallet read made for this press.
// The largest note limits a single delegation even with a larger balance.
export function delegationReview(balance, before, amount, validator, text) {
  const value = networkUnits('sat', amount), largest = balance?.max_delegate_sat_atomic;
  if (!confirmedRead(balance) || balance.balance_verified !== true || balance.verdict !== 'verified' ||
      !ledgerAmount(before) || balance.spendable_sat_atomic !== before || !ledgerAmount(largest) ||
      !value || BigInt(value) > BigInt(largest) || BigInt(largest) > BigInt(before) ||
      !digest(validator) || typeof text !== 'string') return false;
  const left = satLabel(String(BigInt(before) - BigInt(value)));
  const lines = text.split('\n').map(s => s.trim());
  return lines.includes('Delegate ' + satLabel(value) + '?') && lines.includes(validator) &&
    lines.includes('Spendable now: ' + satLabel(before) + ' · Largest note: ' + satLabel(largest) + ' · After settlement: ' + left) &&
    /Network fee\s*\$0\.00(?!\d)/.test(text) && /21 days/.test(text) && /slash/.test(text);
}

// Publication is the first observation. The independent peer still has to
// demonstrate inclusion and the later return of the exact amount.
export function delegationPublication(records, amount, validator, withdrawing, status) {
  if (records.length !== 1 || !digest(validator)) return false;
  const {cmd, request, reply} = records[0];
  const value = networkUnits('sat', amount);
  const matches = row => confirmedRead(row) && row.verdict === 'PUBLISHED' && row.fee_atomic === '0' &&
    row.sat_atomic === value && row.validator === validator;
  if (!value || !accepted(reply)) return false;
  if (!withdrawing) return cmd === 'wallet_delegate_sat' && request?.vidHex === validator &&
    request.amountSat === amount && matches(reply) &&
    status === 'Delegation submitted for ' + amount + ' SAT to ' + validator + ' · confirmation pending.';
  const {tip_tick:tip, window_ticks:windowTicks, tick_ms:tickMs, matures_at_tick:maturity} = request?.schedule || {};
  if (!Array.isArray(reply.undelegated) || reply.undelegated.length !== 1) return false;
  const row = reply.undelegated[0];
  if (!matches(row) || !ledgerAmount(row.yield_atomic) ||
      ['verdict','fee_atomic','sat_atomic','yield_atomic'].some(k=>Object.hasOwn(reply,k) && reply[k] !== row[k])) return false;
  return cmd === 'wallet_undelegate_sat' && confirmedRead(reply) && reply.requested === 1 &&
    units(tip) && [windowTicks,tickMs,maturity].every(n => units(n) && n > 0) &&
    units(reply.tip_tick) && reply.tip_tick >= tip && maturity - reply.tip_tick >= windowTicks &&
    units((maturity - tip) * tickMs) && reply.matures_at_tick === maturity &&
    Array.isArray(request?.reviewed) && request.reviewed.length === 1 &&
    Array.isArray(request.reviewed[0]) && request.reviewed[0].length === 2 &&
    request.reviewed[0][0] === validator && request.reviewed[0][1] === value &&
    status === 'Undelegation submitted for ' + amount + ' SAT · confirmation pending. Submitted yield ' +
      potAmountText(row.yield_atomic) + ' USDm · network fee $0.00. Scheduled maturity at chain tick ' +
      maturity + '. Check your spendable balance for the return.';
}

// A freshly funded wallet has one delegated note. Until maturity, its
// spendable balance must exclude that note, even after requesting release.
export async function delegationPosition(page, {before, amount, validator, maturity = null, timeout}) {
  const value = networkUnits('sat', amount);
  if (!value || !ledgerAmount(before) || !digest(validator) || BigInt(value) > BigInt(before) ||
      (maturity !== null && (!units(maturity) || !maturity)) || !units(timeout) || !timeout) return false;
  const available = String(BigInt(before) - BigInt(value));
  const observed = await page.waitForFunction(({available, balance, amount, value, validator, maturity}) => {
    const list = document.querySelector('#delegateList'), field = document.querySelector('#bondAvail');
    const row = list?.firstElementChild;
    if (!row?.getClientRects().length || list.childElementCount !== 1 || !field?.getClientRects().length ||
        field.dataset.atomic !== available || field.innerText.trim() !== balance ||
        row.dataset.atomic !== value || !row.innerText.startsWith(amount + ' SAT ')) return false;
    if (maturity === null) return row.dataset.state === 'delegated' && row.dataset.validator === validator &&
      row.innerText.startsWith(amount + ' SAT delegated to ' + validator.slice(0,12) + '…');
    return row.dataset.state === 'unbonding' && row.dataset.maturity === String(maturity) &&
      row.innerText.startsWith(amount + ' SAT unbonding') && row.innerText.endsWith('chain tick ' + maturity);
  }, {available, balance:'Spendable: '+satLabel(available), amount, value, validator, maturity},
  {timeout, polling:50}).catch(() => null);
  if (!observed) return false;
  await observed.dispose();
  return true;
}

// Check the two independent waits in the visible publication receipt. No
// elapsed time or successful response is evidence of a returned note.
export function unbondReview(records, text, status, {reads, validator, custody} = {}) {
  if (!Array.isArray(reads) || reads.length !== (status === null ? 1 : 2) ||
      !digest(validator) || !ledgerAmount(custody) || custody === '0' || typeof text !== 'string') return false;
  const first = reads[0];
  const finality = first?.exact?.finality, maturity = first?.lock?.maturity;
  if (!ledgerAmount(finality) || (maturity !== null && !ledgerAmount(maturity)) ||
      !ledgerAmount(first.lock.tip) || (maturity !== null && BigInt(first.lock.tip) < BigInt(maturity))) return false;
  for (const read of reads) {
    const exact = read?.exact;
    if (!confirmedRead(read)) return false;
    if (read?.validator_id !== validator || exact?.custody !== custody || exact.finality !== finality ||
        !ledgerAmount(exact.weight) || BigInt(exact.weight) !== BigInt(custody) + BigInt(finality) ||
        read.lock?.maturity !== maturity || !ledgerAmount(read.lock.tip) || BigInt(read.lock.tip) < BigInt(first.lock.tip)) return false;
  }
  const detail = satLabel(custody) + ' custody · ' + satLabel(finality).replace(/ SAT$/, ' USDm finality');
  const clock = 'Chain tick ' + first.lock.tip + ' · ' +
    (maturity === null ? 'No bond lock reported' : 'Bond maturity at tick ' + maturity);
  const lines = text.split('\n').map(line=>line.trim());
  const seats = lines.filter(line=>/^Validator [0-9a-f]{64}$/i.test(line));
  if (seats.length !== 1 || seats[0] !== 'Validator '+validator ||
      lines.filter(line => line === detail).length !== 1 || !text.includes(clock + '.')) return false;
  if (!text.includes('Unbond your full validator stake?') || !/Network fee\s*\$0\.00(?!\d)/.test(text) ||
      !['earnings stop','slashing','blocks','chain time'].every(part => text.includes(part))) return false;
  if (status === null) return records.length === 0;
  const row = records[0], r = row?.reply;
  const position = row?.request?.reviewed;
  if (records.length !== 1 || row?.cmd !== 'wallet_unbond' || position?.validator_id !== validator ||
      Object.keys(row.request).length !== 1 || position.exact?.custody !== custody ||
      position.exact.finality !== finality || position.exact.weight !== first.exact.weight ||
      position.lock?.tip !== reads[1].lock.tip || position.lock.maturity !== maturity ||
      !confirmedRead(r) || r.status !== 'OK' || r.verdict !== 'PUBLISHED' || typeof status !== 'string' ||
      (Object.hasOwn(r,'fee_atomic') && ![0,'0'].includes(r.fee_atomic))) return false;
  const blocks = r.collateral_returns_after_blocks, ms = r.collateral_returns_after_chain_ms;
  if (!units(blocks) || !units(ms) || !blocks || !ms) return false;
  const reviewed = 'Unbond submitted · confirmation pending. Validator '+validator+'. Reviewed weights '+detail+'. Network fee $0.00. ';
  if (!status.startsWith(reviewed)) return false;
  const message = /^Once the exit takes effect, SAT stays locked and subject to slashing for at least (\d+) blocks? and (.+) of chain time\. Check your spendable balance for the return\.$/.exec(status.slice(reviewed.length));
  if (!message || message[1] !== String(blocks)) return false;
  const words = message[2].split(' ');
  const scales = {day:86400000,hour:3600000,minute:60000,second:1000,ms:1};
  let elapsed = 0n, last = Infinity;
  for (let i=0; i<words.length; i+=2) {
    const amount = words[i], name = words[i+1];
    if (!/^[1-9]\d{0,15}$/.test(amount) || !name) return false;
    const scale = scales[name === 'ms' ? name : name.replace(/s$/, '')];
    if (!units(scale) || scale >= last) return false;
    elapsed += BigInt(amount) * BigInt(scale);
    last = scale;
  }
  return elapsed === BigInt(ms);
}

// The visible debit and seat must agree in one frame. Matching only a
// suffix would allow 10.0055 SAT to stand in for 0.0055 SAT.
export async function bondPosition(page, available, timeout, seat = null) {
  if (!ledgerAmount(available) || !units(timeout) || !timeout ||
      (seat !== null && (!digest(seat.validator) || !ledgerAmount(seat.weight) || seat.weight === '0'))) return false;
  const label = seat && seat.validator.slice(0,12) + '… · ' + satLabel(seat.weight) + ' bonded · tap to choose';
  const observed = await page.waitForFunction(({available, text, validator, label}) => {
    const field = document.querySelector('#bondAvail');
    if (!field?.getClientRects().length || field.dataset.atomic !== available || field.innerText.trim() !== text) return false;
    if (!validator) return true;
    const rows = [...document.querySelectorAll('#delegateValidators .validator-row')].filter(r=>r.dataset.vid === validator);
    return rows.length === 1 && !!rows[0].getClientRects().length && rows[0].innerText.trim() === label;
  }, {available, text:'Spendable: ' + satLabel(available), validator:seat?.validator, label},
  {timeout, polling:50}).catch(()=>null);
  if (!observed) return false;
  await observed.dispose();
  return true;
}

// The controlled journey has no concurrent transfers or rewards. Cross-check
// the decimal spendable field against the same asset in both holdings maps.
// A fully consumed asset can disappear, but the explicit zero is mandatory.
function satSnapshot(b, tag) {
  if (!confirmedRead(b) || b.balance_verified !== true || b.verdict !== 'verified' ||
      !ledgerAmount(b.spendable_sat_atomic) ||
      ![b.asset_units,b.assets_atomic].every(m=>m && typeof m==='object' && !Array.isArray(m))) return null;
  const names = Object.keys(b.asset_units).filter(k=>b.asset_units[k]==='SAT');
  if (tag && !names.length && b.spendable_sat_atomic==='0' &&
      !Object.hasOwn(b.assets_atomic,tag) && !Object.hasOwn(b.asset_units,tag)) return {tag,amount:0n};
  if (names.length!==1 || !/^[0-9a-f]{48}$/.test(names[0]) || (tag && names[0]!==tag)) return null;
  const n=b.assets_atomic[names[0]];
  return units(n) && String(n)===b.spendable_sat_atomic ? {tag:names[0],amount:BigInt(n)} : null;
}

// A published exit cannot credit the principal while it is still locked.
// This tests liquid funds only. The peer must also find the full bond
// in the return queue before the journey can claim a zero fee.
export function unbondLiquidUnchanged(opening, closing, available) {
  const start = satSnapshot(opening), end = start && satSnapshot(closing,start.tag);
  return !!(start && end && ledgerAmount(available) && start.amount === BigInt(available) &&
    start.amount === end.amount && finalCash(opening,opening.atomic) && finalCash(closing,opening.atomic));
}

// Called only after checking the displayed confirmation, publication and
// spendable balance. Credit on another node and finality need separate evidence.
export function observeBondDebit(cmd, records, opening, closing, step) {
  const row=records.length===1 && records[0], r=row?.reply, request=row?.request;
  const start=satSnapshot(opening), end=start && satSnapshot(closing,start.tag);
  const all=cmd==='wallet_become_validator', delegate=cmd==='wallet_delegate_sat';
  const amount=all ? request?.reviewedAtomic : networkUnits('sat',request?.amountSat);
  const matched=row?.cmd===cmd && confirmedRead(r) && ledgerAmount(amount) && amount!=='0' &&
    (delegate ? r.verdict==='PUBLISHED' && r.sat_atomic===amount && digest(request.vidHex) && r.validator===request.vidHex :
      (all ? r.became_validator===true && r.target_atomic===amount : cmd==='wallet_bond_sat') &&
      bondPublication(r,BigInt(amount)));
  const debit=!!(matched && start && end && start.amount-end.amount===BigInt(amount) && (!all || end.amount===0n));
  const fees=debit && r.fee_atomic==='0' && finalCash(opening,opening.atomic) && finalCash(closing,opening.atomic);
  step('outcome '+cmd+' debit',debit,'Compare the reviewed SAT amount with the decrease in spendable holdings');
  step('outcome '+cmd+' fees',fees,'Check the zero-fee receipt, SAT decrease and final USDm balance');
  return fees;
}

// A withdrawal exchanges a delegated position for a locked one. Only its
// yield can increase liquid funds in this isolated, zero-fee journey. The
// other node must separately observe the debit from the validator's weight.
export function undelegationFees(records, {before, amount, validator}, status, opening, closing) {
  if (!delegationPublication(records,amount,validator,true,status) || !ledgerAmount(before)) return false;
  const receipt = records[0].reply.undelegated[0];
  const start = satSnapshot(opening), end = start && satSnapshot(closing,start.tag);
  if (!start || !end || start.amount + BigInt(receipt.sat_atomic) !== BigInt(before) ||
      end.amount !== start.amount || !ledgerAmount(receipt.yield_atomic) || !finalCash(opening,opening.atomic)) return false;
  const cash = BigInt(opening.atomic) + BigInt(receipt.yield_atomic);
  return cash <= BigInt(Number.MAX_SAFE_INTEGER) && finalCash(closing,Number(cash));
}

// Check the wallet after the scheduled release, separately from both
// the yield and the larger validator bond. This does not prove finality.
export function undelegationReturned(records, {before, amount, validator}, status, locked, closing, positions) {
  if (!delegationPublication(records,amount,validator,true,status) || !ledgerAmount(before) ||
      !confirmedRead(positions) || !Array.isArray(positions.delegations) || positions.delegations.length !== 0) return false;
  const terms = records[0].request.schedule, clock = positions.schedule;
  if (!units(clock?.tip_tick) || clock.tip_tick < terms.matures_at_tick ||
      clock.tick_ms !== terms.tick_ms || clock.window_ticks !== terms.window_ticks) return false;
  const start = satSnapshot(locked), end = start && satSnapshot(closing,start.tag);
  return !!(start && end && end.amount === BigInt(before) &&
    units(closing.max_send_atomic?.[end.tag]) && BigInt(closing.max_send_atomic[end.tag]) === end.amount &&
    end.amount - start.amount === BigInt(records[0].reply.undelegated[0].sat_atomic) &&
    finalCash(locked,locked.atomic) && finalCash(closing,locked.atomic));
}

// Validate publication separately from the validator seat and its later return.
export function bondReview(records, amount, text, status = null, {before, opening, confirmed} = {}) {
  const value = networkUnits('sat', amount);
  const matches = b => confirmedRead(b) && b.balance_verified === true && b.verdict === 'verified' && b.spendable_sat_atomic === before;
  if (!value || !ledgerAmount(value) || !ledgerAmount(before) || !matches(opening) ||
      BigInt(value) > BigInt(before) || typeof text !== 'string') return false;
  const asked = BigInt(value);
  const remaining = satLabel(String(BigInt(before) - asked));
  const expected=['Bond '+satLabel(value),'You bond No dollar price available',
    satLabel(value)+' — no live SAT dollar price','Your SAT No dollar price available',
    'Spendable now: '+satLabel(before)+' · After full bond: '+remaining,'Network fee $0.00 no USDm is spent',
    '⚠ Bonded SAT is locked until you unbond. The default unbonding window is 21 days. A validator can lose part of the bond through slashing.',
    'Cancel Bond'];
  if (!asked || text.trim().replace(/\s+/g,' ')!==expected.join(' ')) return false;
  if (status === null) return records.length === 0;
  const row = records[0], r = row?.reply;
  return matches(confirmed) && records.length === 1 && row?.cmd === 'wallet_bond_sat' && row.request?.amountSat === amount &&
    bondPublication(r, asked) && visibleBond(status, r, String(asked));
}
function visibleBond(status, r, units, validator=false) {
  const pending='Bond submitted for ' + satLabel(r.piece_atomic) +
    ' of ' + satLabel(units) + ' · confirmation pending. Target weight ' + satLabel(r.target_atomic) + '.' +
    (r.pieces_left?' The wallet adds the rest as each piece seats.':'');
  return status===pending || (validator && status===pending+' The keep-awake setting could not be saved.');
}
function satLabel(value) {
  const digits = value.padStart(9, '0');
  return (digits.slice(0, -8) + '.' + digits.slice(-8)).replace(/0+$/, '').replace(/\.$/, '') + ' SAT';
}
function bondPublication(r, asked) {
  if (!confirmedRead(r) || r.verdict !== 'PUBLISHED' || r.requested_atomic !== String(asked) || r.fee_atomic !== '0' ||
      ![r.piece_atomic, r.weight_atomic, r.target_atomic].every(ledgerAmount)) return false;
  const p = BigInt(r.piece_atomic), w = BigInt(r.weight_atomic), t = BigInt(r.target_atomic);
  return p > 0n && p <= asked && w >= p && t - w === asked - p && r.pieces_left === (p < asked) && r.rebond === (w > p);
}
// A validator may add several pieces. Require the first and final weights
// to reconcile with the approved increase, including existing weight.
export function validatorReview(records, units, text, status = null) {
  if (!ledgerAmount(units) || units === '0' || typeof text!=='string') return false;
  const expected=['Become a validator','You bond No dollar price available',satLabel(units)+' — all your spendable SAT',
    'Network fee $0.00 no USDm is spent','⚠ This computer must stay online. The default exit window is 21 days.',
    'Seven days offline retires it. Double-signing or a bad key burns its bond. Helping steal from the reserve burns the bond and delegated SAT.',
    'Cancel Become a validator'];
  if (text.trim().replace(/\s+/g,' ')!==expected.join(' ')) return false;
  if (status === null) return records.length === 0;
  const row = records[0], r = row?.reply;
  return records.length === 1 && row?.cmd === 'wallet_become_validator' && row.request?.reviewedAtomic === units &&
    r?.became_validator === true && bondPublication(r, BigInt(units)) &&
    visibleBond(status, r, units, true);
}
const ledgerAmount = s => typeof s === 'string' && /^(0|[1-9]\d{0,19})$/.test(s) && BigInt(s) <= 0xffffffffffffffffn;
const digest = s => typeof s === 'string' && /^[0-9a-f]{64}$/i.test(s) && !/^0+$/.test(s);

// The creation receipt binds both names. The DEX uses the note tag, pools use the
// chain id. Only the first creation goes through the site's two navigation links.
export function poolCreationMatches(row, symbol, whole, links) {
  if (!confirmedRead(row) || row.status !== 'OK' || row.kind !== 'token' || row.symbol !== symbol ||
      !digest(row.asset_id) || row.tx_hash !== row.asset_id || typeof row.asset_tag_hex !== 'string' ||
      !/^[0-9a-f]{48}$/.test(row.asset_tag_hex) || /^0+$/.test(row.asset_tag_hex) ||
      !units(row.supply_atomic) || !/^[1-9]\d{0,11}$/.test(whole) ||
      BigInt(row.supply_atomic) !== BigInt(whole) * 100000000n) return false;
  if (links === undefined) return true;
  return Array.isArray(links) && links.length === 2 &&
    links.includes('#/pools?token=' + row.asset_id) && links.includes('#/token?t=' + row.asset_tag_hex);
}
const poolUnits = n => typeof n==='string' && /^(0|[1-9]\d{0,19})$/.test(n) && BigInt(n)<=0xffffffffffffffffn;
// This site's token ask uses two exact grid amounts. Check the public
// 64-block expiry and all four displayed rows before allowing the post.
export function bookAskReview(p,view) {
  if (!view?.unique || !view.warned || view.title!=='An app asks to post an order' ||
      !Array.isArray(view.rows) || view.rows.length!==4 ||
      typeof p?.give!=='string' || !/^[0-9a-f]{48}$/.test(p.give) ||
      p.give===p.get || p.get!=='0'.repeat(48) ||
      ![p.lot,p.pay,p.expires].every(n=>poolUnits(n) && n!=='0')) return false;
  const [offer,request,expiry,fee]=view.rows;
  const block=(BigInt(p.expires)+63n)/64n*64n;
  return block<=0xffffffffffffffffn &&
    offer?.label==='You offer' && offer.detail===potAmountText(p.lot)+' · '+p.give &&
    offer.value==='No dollar price available' && request?.label==='You request' &&
    request.detail===potAmountText(p.pay)+' · USDm' && request.value===ionPrice(p.pay) &&
    expiry?.label==='Expires' && expiry.detail==='Block '+block && expiry.value==='No dollar price available' &&
    fee?.label==='Posting fee' && fee.value==='$0.00' && fee.detail==='';
}

// Acceptance on the maker's node only. Never substitute this for the
// separate peer observation or evidence of a completed trade.
export function bookAskPosted(r) {
  return confirmedRead(r) && r.resting===true && r.refused===null &&
    units(r.level) && r.level<64 && digest(r.nullifier);
}

// The isolated market has a single ask. Compare each displayed cost
// with the inclusive quote, and require the complete admission receipt.
export function bookTakeQuote(ask,q) {
  return confirmedRead(q) && q.liquidity===true && q.rungs===1 &&
    poolUnits(ask?.lot) && poolUnits(ask.pay) && ask.pay!=='0' && ask.lot!=='0' &&
    typeof ask.give==='string' && /^[0-9a-f]{48}$/.test(ask.give) &&
    ask.get==='0'.repeat(48) && ask.give!==ask.get &&
    units(q.total_in) && BigInt(q.total_in)>=BigInt(ask.pay) && q.total_in<=300000000 &&
    units(q.total_out) && String(q.total_out)===ask.lot;
}

export function bookTakeReview(ask,q,view) {
  if (!bookTakeQuote(ask,q) || !view?.unique || !view.warned || !Array.isArray(view.rows) ||
      view.rows.length!==5 || view.title!=='An app asks to swap') return false;
  const [debit,credit,trading,wallet,total]=view.rows;
  const paid=BigInt(q.total_in), included=paid-BigInt(ask.pay), fee=paid*25n/10000n;
  const cash=(r,label,n)=>r?.label===label && r.detail===potAmountText(n)+' · USDm' && r.value===ionPrice(n);
  return cash(debit,'You pay including trading fees',paid) &&
    credit?.label==='You receive before wallet fees' && credit.detail===potAmountText(ask.lot)+' · '+ask.give &&
    credit.value==='No dollar price available' && cash(trading,'Trading fee included above',included) &&
    wallet?.label==='Wallet fee (0.25% of USDm)' && wallet.value===ionPrice(fee) &&
    cash(total,'Total USDm cost',paid+fee);
}

export function bookTakeAccepted(ask,q,r) {
  return bookTakeQuote(ask,q) && confirmedRead(r) && r.complete===true &&
    r.planned_rungs===1 && r.settled_rungs===1 && Array.isArray(r.refused) && !r.refused.length &&
    r.total_in===q.total_in && r.total_out===q.total_out && r.paid_atomic===String(q.total_in) &&
    r.received_atomic===ask.lot && r.app_fee_atomic===String(BigInt(q.total_in)*25n/10000n);
}

// The two fresh pools in the Web3 journey have no other traders or LPs.
// Bind each approval to its own final orders, including any returned excess.
export function ionAddReview(p,symbol,view) {
  if (!view?.unique || !view.warned || !Array.isArray(view.rows) || view.rows.length!==4 ||
      !digest(p?.token) || ![p.tokenAtomic,p.usdmAtomic].every(poolUnits) ||
      !/^[A-Za-z0-9]{1,32}$/.test(symbol)) return 0;
  const [cash,asset,total,fee]=view.rows;
  const parts=Number(/^([1-9]\d{0,9}) /.exec(fee?.detail)?.[1]);
  if (!units(parts) || parts>4294967295 || BigInt(parts)>BigInt(p.tokenAtomic) || BigInt(parts)>BigInt(p.usdmAtomic)) return 0;
  const price=ionPrice;
  const charge=BigInt(parts)*100000n, debit=BigInt(p.usdmAtomic)+charge;
  return cash?.label==='You add' && cash.detail===potAmountText(p.usdmAtomic)+' USDm' && cash.value===price(p.usdmAtomic) &&
    asset?.label==='You add' && asset.detail===potAmountText(p.tokenAtomic)+' '+symbol &&
    total?.label==='Total USDm including fees' && total.value===price(debit) && total.detail===potAmountText(debit)+' USDm' &&
    fee.label==='Maximum network fee' && fee.value===price(charge) &&
    fee.detail===parts+(parts===1?' order':' orders')+' at $0.001 each' ? parts : 0;
}

export function ionAddReceipts(r,parts,prior) {
  const complete=o=>confirmedRead(o) && !['complete','left_token_atomic','left_usdm_atomic'].some(k=>Object.hasOwn(o,k));
  if (!units(parts) || !parts || !complete(r) || !confirmedRead(prior) || !Array.isArray(prior.orders)) return null;
  const receipts=parts===1?[r]:r.orders;
  if (!Array.isArray(receipts) || receipts.length!==parts ||
      (parts>1 && (r.status!=='OK' || r.parts_sent!==parts || 'accepted' in r || 'order_id' in r)) ||
      !receipts.every(o=>complete(o) && o.accepted===true && digest(o.order_id) &&
        o.order_id===o.order_id.toLowerCase() && !('orders' in o) && !('parts_sent' in o))) return null;
  const ids=receipts.map(o=>o.order_id), unique=new Set(ids);
  return unique.size===parts && prior.orders.every(o=>digest(o?.order_id) && !unique.has(o.order_id.toLowerCase())) ? ids : null;
}

export function ionAddReady(p,symbol,before) {
  const r=before?.pool, v=before?.position;
  return digest(p?.token) && [p.tokenAtomic,p.usdmAtomic].every(n=>poolUnits(n) && n!=='0') &&
    confirmedRead(r) && r.status==='OK' && r.ready===true && r.found===false && !r.pool && r.pending===0 &&
    typeof symbol==='string' && r.asset?.symbol===symbol && confirmedRead(v) && v.shares==='0' &&
    Array.isArray(v.locked) && !v.locked.length && Array.isArray(v.share_notes) && !v.share_notes.length &&
    poolUnits(v.token) && poolUnits(v.usdm) && BigInt(v.token)>=BigInt(p.tokenAtomic) &&
    BigInt(v.usdm)>=BigInt(p.usdmAtomic)+100000n;
}

export function ionAddDelivery(p,ids,before,after,current) {
  const r=after?.pool, pool=r?.pool, v=after?.position;
  if (!ionAddReady(p,pool?.symbol,before) || !confirmedRead(r) || r.status!=='OK' || r.ready!==true ||
      r.found!==true || r.pending!==0 || pool.kind!=='pool' || pool.token!==p.token || !units(pool.settled_through) ||
      pool.locked_shares!=='1000' || !confirmedRead(v) || !Array.isArray(v.locked) || v.locked.length ||
      ![v.token,v.usdm,v.shares].every(poolUnits) || !Array.isArray(v.share_notes) || !v.share_notes.every(poolUnits) ||
      !confirmedRead(current) || !Array.isArray(current.orders) || !Array.isArray(ids) || !ids.length ||
      new Set(ids).size!==ids.length || !ids.every(digest)) return false;
  let x=0n,y=0n,s=0n,offerX=0n,offerY=0n;
  const notes=[];
  for (const id of ids) {
    const matches=current.orders.filter(o=>o?.order_id===id);
    const o=matches[0];
    if (matches.length!==1 || !confirmedRead(o) || o.kind!==2 || o.token!==p.token || o.hop!=='' ||
        o.shares!=='0' || o.settled!==true || o.final!==true || o.outcome!=='delivered' ||
        ![o.x,o.y].every(poolUnits) || !Array.isArray(o.paid)) return false;
    const paid=new Map();
    for (const n of o.paid) {
      if (!['token','usdm','share'].includes(n?.asset) || paid.has(n.asset) || !poolUnits(n.atomic) || n.atomic==='0') return false;
      paid.set(n.asset,BigInt(n.atomic));
    }
    const a=BigInt(o.x), b=BigInt(o.y), minted=paid.get('share');
    if (!minted) return false;
    offerX+=a; offerY+=b;
    notes.push(String(minted));
    let usedX=a, usedY=b;
    if (s===0n) {
      s=minted+1000n;
      if (s*s>a*b || (s+1n)**2n<=a*b) return false;
    } else {
      const sx=a*s/x, sy=b*s/y;
      if (minted!==(sx<sy?sx:sy)) return false;
      usedX=(minted*x+s-1n)/s;
      usedY=(minted*y+s-1n)/s;
      s+=minted;
    }
    if ((paid.get('token')??0n)!==a-usedX || (paid.get('usdm')??0n)!==b-usedY) return false;
    x+=usedX; y+=usedY;
  }
  return String(offerX)===p.tokenAtomic && String(offerY)===p.usdmAtomic &&
    pool.token_atomic===String(x) && pool.usdm_atomic===String(y) && pool.shares===String(s) &&
    v.shares===String(s-1000n) && notes.sort().join(',')===[...v.share_notes].sort().join(',') &&
    BigInt(before.position.token)-BigInt(v.token)===x &&
    BigInt(before.position.usdm)-BigInt(v.usdm)===y+100000n*BigInt(ids.length);
}

// The site trades alone in this newly created pool. For a single input,
// defi_clear::clear reduces to outputReserve * net / (inputReserve + net).
function ionTerms(method,p,pool) {
  if (!digest(p?.token) || pool?.token!==p.token || pool.kind!=='pool' ||
      typeof pool.symbol!=='string' || !/^[A-Za-z0-9]{1,32}$/.test(pool.symbol)) return null;
  if (method==='ionClaim') {
    const {creator_owed_token_atomic:x,creator_owed_usdm_atomic:y}=pool;
    if (![x,y].every(poolUnits) || (x==='0' && y==='0')) return null;
    return {kind:5,x:'0',y:'1',token:BigInt(x),cash:BigInt(y)+1n};
  }
  const buy=method==='ionBuy', input=buy?p.usdmAtomic:p.tokenAtomic, f=pool.fee;
  if ((!buy && method!=='ionSell') || ![p.minOut,input].every(n=>poolUnits(n) && n!=='0') ||
      ![f?.pool_bps,f?.protocol_bps,f?.publisher_bps,f?.creator_bps,f?.total_bps].every(units) ||
      f.total_bps>=10000 || f.pool_bps+f.creator_bps+f.protocol_bps+f.publisher_bps!==f.total_bps) return null;
  const part=bps=>BigInt(input)*BigInt(bps)/10000n;
  return {kind:buy?0:1,x:buy?'0':input,y:buy?input:'0',input:BigInt(input),
    fee:(BigInt(input)*BigInt(f.total_bps)+9999n)/10000n,creator:part(f.creator_bps),
    retained:BigInt(input)-part(f.creator_bps)-part(f.protocol_bps)-part(f.publisher_bps)};
}

export function ionTradeReview(method,p,pool,view) {
  const t=ionTerms(method,p,pool);
  if (!t || !view?.unique || !view.warned || !Array.isArray(view.rows) || view.rows.length!==(t.kind===1?5:4)) return false;
  const [a,b,c,d]=view.rows, network=view.rows.at(-1);
  const token=n=>potAmountText(n)+' '+pool.symbol, cash=n=>potAmountText(n)+' USDm';
  const estimate=(n,cost=false)=>units(pool.price_e12) && pool.price_e12>0 ?
    ionPrice((BigInt(n)*BigInt(pool.price_e12)+(cost?999999999999n:0n))/1000000000000n) : 'No dollar price available';
  if (network?.value!=='$0.001') return false;
  if (t.kind===5) return network.label==='Network fee (included)' &&
    a?.label==='Total debit now' && a.value==='$0.00100001' && a.detail==='0.00000001 USDm returned at settlement' &&
    b?.label==='Estimated payout' && b.value===ionPrice(t.cash) && b.detail===cash(t.cash-1n)+' in fees + 0.00000001 USDm returned' &&
    c?.label==='Estimated token fees' && c.detail===token(t.token) && c.value===estimate(t.token);
  const rate=pool.fee.total_bps;
  if (network.label!=='Network fee' || b?.label!=='You receive (at least)' ||
      c?.label!=='Pool fee included ('+Math.floor(rate/100)+'.'+String(rate%100).padStart(2,'0')+'%)') return false;
  return t.kind===0 ? a?.label==='You pay' && a.detail===cash(t.input) && a.value===ionPrice(t.input) &&
    b.detail===token(p.minOut) && b.value===estimate(p.minOut) && c.value===ionPrice(t.fee) && c.detail===cash(t.fee) :
    a?.label==='You sell' && a.detail===token(t.input) && a.value===estimate(t.input,true) &&
    b.detail===cash(p.minOut) && b.value===ionPrice(p.minOut) && c.value===estimate(t.fee,true) &&
    c.detail===token(t.fee) && d?.label==='Creator payment' && d.value==='$0.00000001' &&
    d.detail==='Maximum USDm debit $0.00100001';
}

function poolStateValid(p,s) {
  const r=s?.pool, a=r?.pool, v=s?.position;
  return confirmedRead(r) && r.status==='OK' && r.ready===true && r.found===true && r.pending===0 &&
    a?.kind==='pool' && a.token===p?.token && units(a.settled_through) && units(a.batch) &&
    [a.token_atomic,a.usdm_atomic,a.shares].every(n=>poolUnits(n) && n!=='0') &&
    [a.creator_owed_token_atomic,a.creator_owed_usdm_atomic,a.locked_shares].every(poolUnits) &&
    confirmedRead(v) && [v.token,v.usdm,v.shares].every(poolUnits) && Array.isArray(v.locked);
}

function ionTradeState(p,s) {
  return poolStateValid(p,s) && !s.position.locked.length;
}

export function ionTradeDelivery(method,p,before,after,id,current) {
  if (!digest(id) || !ionTradeState(p,before) || !ionTradeState(p,after) ||
      !confirmedRead(current) || !Array.isArray(current.orders)) return false;
  const a=before.pool.pool, b=after.pool.pool, t=ionTerms(method,p,a);
  const matches=current.orders.filter(o=>o?.order_id===id), row=matches[0];
  if (!t || matches.length!==1 || !confirmedRead(row) || row.token!==p.token || row.kind!==t.kind ||
      row.hop!=='' || row.x!==t.x || row.y!==t.y || row.shares!=='0' || row.final!==true || row.settled!==true ||
      row.outcome!=='delivered' || !Array.isArray(row.paid) || b.symbol!==a.symbol ||
      a.shares!==b.shares || a.locked_shares!==b.locked_shares || before.position.shares!==after.position.shares ||
      b.batch!==a.batch+1 || b.settled_through<=a.settled_through) return false;
  let x=BigInt(a.token_atomic), y=BigInt(a.usdm_atomic);
  let cx=BigInt(a.creator_owed_token_atomic), cy=BigInt(a.creator_owed_usdm_atomic);
  let token=0n,usdm=0n;
  if (t.kind===5) {
    token=t.token; usdm=t.cash;
    cx=0n; cy=0n;
  } else {
    const buy=t.kind===0, net=t.input-t.fee;
    const out=net*(buy?x:y)/((buy?y:x)+net);
    if (out<BigInt(p.minOut)) return false;
    if (buy) { token=out; x-=out; y+=t.retained; cy+=t.creator; }
    else { usdm=out; y-=out; x+=t.retained; cx+=t.creator; cy+=1n; }
  }
  const expected=[['token',token],['usdm',usdm]].filter(([,amount])=>amount>0n);
  const change=k=>BigInt(after.position[k])-BigInt(before.position[k]);
  return row.paid.length===expected.length &&
    expected.every(([asset,n])=>row.paid.some(v=>v?.asset===asset && v.atomic===String(n))) &&
    change('token')===token-BigInt(t.x) && change('usdm')===usdm-BigInt(t.y)-100000n-(t.kind===1?1n:0n) &&
    b.token_atomic===String(x) && b.usdm_atomic===String(y) &&
    b.creator_owed_token_atomic===String(cx) && b.creator_owed_usdm_atomic===String(cy);
}

// The controlled Web3 pool has one provider and at most one lock date.
// Compare the public quantities with the wallet's notes, including change.
function sharePosition(p,s) {
  if (!poolStateValid(p,s)) return null;
  const a=s.pool.pool, v=s.position;
  const sum=notes=>Array.isArray(notes) && notes.every(n=>poolUnits(n) && n!=='0') ?
    notes.reduce((n,t)=>n+BigInt(t),0n) : -1n;
  if (!Array.isArray(a.locks) || a.locks.length!==v.locked.length || v.locked.length>1 ||
      sum(v.share_notes)!==BigInt(v.shares)) return null;
  const l=v.locked[0], published=a.locks[0];
  if (v.locked.length && (!units(l?.unit) || !l.unit || l.unit!==published?.unit ||
      !poolUnits(l.shares) || l.shares==='0' || l.shares!==published.shares ||
      l.unlock_secs!==l.unit*60 || published.unlock_secs!==l.unlock_secs || sum(l.notes)!==BigInt(l.shares))) return null;
  const locked=BigInt(l?.shares??0);
  return BigInt(v.shares)+locked+BigInt(a.locked_shares)===BigInt(a.shares) ?
    {locked,unit:l?.unit??0,free:BigInt(v.shares)} : null;
}

function shareTerms(method,p,s) {
  const start=sharePosition(p,s);
  const kind={ionRemove:3,ionRemoveLocked:3,ionUnlock:7,ionLock:6}[method];
  if (!start || ![3,6,7].includes(kind) || !digest(p.token) || !poolUnits(p.shares) || p.shares==='0') return null;
  const from=method==='ionRemove'?0:kind===6?p.fromUnit:p.unit, until=kind===6?p.untilUnit:0;
  if (!units(from) || !units(until) || (kind===6 && (from!==0 || !until || start.locked)) ||
      ((kind===7 || method==='ionRemoveLocked') && (!from || from!==start.unit))) return null;
  const pool=s.pool.pool, notes=from?s.position.locked[0].notes:s.position.share_notes;
  let left=BigInt(p.shares), x=BigInt(pool.token_atomic), y=BigInt(pool.usdm_atomic), total=BigInt(pool.shares);
  const parts=[];
  for(const n of notes){
    if (!left) break;
    const qty=BigInt(n)>left?left:BigInt(n);
    const ox=x*qty/total, oy=y*qty/total;
    parts.push({qty,ox,oy});
    if(kind===3){ x-=ox; y-=oy; total-=qty; }
    left-=qty;
  }
  if(left || !parts.length) return null;
  const qty=BigInt(p.shares);
  return {kind,from,until,parts,start,qty,x,y,total,
    token:kind===3?BigInt(pool.token_atomic)-x:x*qty/total,
    cash:kind===3?BigInt(pool.usdm_atomic)-y:y*qty/total};
}

export function ionShareReview(method,p,s,view) {
  const t=shareTerms(method,p,s);
  if (!t || !view?.unique || !view.warned || !Array.isArray(view.rows) ||
      view.rows.length!==(t.from||t.until?6:5)) return 0;
  const [shares,cash,token,date]=view.rows, creator=view.rows.at(-2), fee=view.rows.at(-1);
  const num=t.parts.length, n=BigInt(num), symbol=s.pool.pool.symbol;
  const minute=t.until||t.from;
  if (minute) {
    const title=new Date(minute*60000).toLocaleString('en-GB',{weekday:'long',day:'numeric',month:'long',
      year:'numeric',hour:'2-digit',minute:'2-digit',timeZone:'UTC'})+' UTC';
    if(date?.label!==(t.until?'Unlocks on':'Locked until') || date.detail!==title) return 0;
  }
  return shares?.label===(t.kind===6?'You lock':t.kind===7?'You unlock':'You hand back') &&
    shares.detail===potAmountText(t.qty)+' shares' &&
    cash?.label===(t.kind===3?'Estimated payout':'USDm in pool (estimated)') &&
    cash.detail===potAmountText(t.cash)+' USDm' && cash.value===ionPrice(t.cash) &&
    token?.label===(t.kind===3?'Estimated payout':'Tokens in pool (estimated)') &&
    token.detail===potAmountText(t.token)+' '+symbol && creator?.label==='Creator payment' &&
    creator.value===ionPrice(n) && creator.detail==='Maximum USDm debit '+ionPrice(100001n*n) &&
    fee?.label==='Maximum network fee' && fee.value===ionPrice(100000n*n) &&
    fee.detail===num+(num===1?' order':' orders')+' at $0.001 each' ? num : 0;
}

export function ionShareReceipts(r,count,prior) {
  if (!confirmedRead(r) || r.accepted!==true || r.complete!==true || r.left_shares!=='0' ||
      !Array.isArray(r.orders) || !units(count) || !count || r.orders.length!==count ||
      Object.hasOwn(r,'order_id') || !confirmedRead(prior) || !Array.isArray(prior.orders)) return null;
  const ids=new Set(r.orders);
  return ids.size===count && r.orders.every(id=>digest(id) && id===id.toLowerCase()) &&
    prior.orders.every(o=>digest(o?.order_id) && !ids.has(o.order_id.toLowerCase())) ? r.orders : null;
}

export function ionShareDelivery(method,p,before,after,ids,current) {
  const t=shareTerms(method,p,before), end=sharePosition(p,after);
  if (!t || !end || !Array.isArray(ids) || ids.length!==t.parts.length || !ids.every(digest) ||
      new Set(ids).size!==ids.length || !confirmedRead(current) || !Array.isArray(current.orders)) return false;
  for(const [i,id] of ids.entries()){
    const found=current.orders.filter(o=>o?.order_id===id), o=found[0];
    const {qty,ox,oy}=t.parts[i];
    if(found.length!==1 || !confirmedRead(o) || o.final!==true || o.settled!==true || o.outcome!=='delivered' ||
        o.token!==p.token || o.hop!=='' || o.kind!==t.kind || o.lock_from!==t.from || o.lock_until!==t.until ||
        o.x!=='0' || o.y!=='0' || o.shares!==String(qty) || !Array.isArray(o.paid)) return false;
    const expected=t.kind===3?[['token',ox],['usdm',oy]]:[[t.kind===6?'locked':'share',qty]];
    if(o.paid.length!==expected.length || !expected.every(([asset,n])=>n>0n &&
        o.paid.some(item=>item?.asset===asset && item.atomic===String(n)))) return false;
  }
  const a=before.pool.pool, b=after.pool.pool, n=BigInt(ids.length);
  const change=k=>BigInt(after.position[k])-BigInt(before.position[k]);
  return b.symbol===a.symbol && b.batch>a.batch && b.batch<=a.batch+ids.length && b.settled_through>a.settled_through &&
    b.locked_shares===a.locked_shares && b.shares===String(t.total) && b.token_atomic===String(t.x) &&
    b.usdm_atomic===String(t.y) && b.creator_owed_token_atomic===a.creator_owed_token_atomic &&
    BigInt(b.creator_owed_usdm_atomic)===BigInt(a.creator_owed_usdm_atomic)+n &&
    end.locked===t.start.locked+(t.until?t.qty:t.from?-t.qty:0n) &&
    end.unit===(end.locked?t.until||t.start.unit:0) &&
    end.free===t.start.free+(t.kind===7?t.qty:t.from?0n:-t.qty) &&
    change('token')===(t.kind===3?t.token:0n) && change('usdm')===(t.kind===3?t.cash:0n)-100001n*n;
}

function ionPrice(n) {
  const [whole,fraction='']=potAmountText(n).split('.');
  return '$'+BigInt(whole).toLocaleString('en-US')+'.'+fraction.padEnd(2,'0');
}

function swapSnapshot(p,s) {
  if (!p || !s || !digest(p.from) || !digest(p.to) || p.from===p.to ||
      ![p.tokenAtomic,p.minUsdm,p.minOut].every(n=>poolUnits(n) && n!=='0')) return false;
  for(const [read,token] of [[s.a,p.from],[s.b,p.to]]) {
    const pool=read?.pool;
    if (!confirmedRead(read) || read.status!=='OK' || read.ready!==true || read.found!==true ||
        read.pending!==0 || pool?.token!==token || !units(pool.settled_through) ||
        ![pool.token_atomic,pool.usdm_atomic,pool.shares].every(n=>poolUnits(n) && n!=='0')) return false;
  }
  return [s.source,s.target].every(pos=>confirmedRead(pos) && poolUnits(pos.token) && poolUnits(pos.usdm)) &&
    s.source.usdm===s.target.usdm;
}

// Compute the displayed terms independently of the wallet's formatter.
export function ionSwapReview(p,s,view) {
  if (!swapSnapshot(p,s) || !view?.unique || !view.warned || view.rows?.length!==7) return false;
  const [a,b]=[s.a.pool,s.b.pool], [x,y]=[a.fee?.total_bps,b.fee?.total_bps];
  if (![x,y].every(n=>units(n) && n<10000) || ![a,b].every(v=>/^[A-Za-z0-9]{1,32}$/.test(v.symbol))) return false;
  const dec=n=>String(BigInt(n)/100000000n)+('.'+String(BigInt(n)%100000000n).padStart(8,'0')).replace(/0+$/,'').replace(/\.$/,'');
  const fee=(v,bps)=>(BigInt(v)*BigInt(bps)+9999n)/10000n;
  const rate=n=>Math.floor(n/100)+'.'+String(n%100).padStart(2,'0')+'%';
  const [sale,receive,floor,first,second,creator,network]=view.rows;
  return sale?.label==='You sell' && sale.detail===dec(p.tokenAtomic)+' '+a.symbol &&
    receive?.label==='You receive (at least)' && receive.detail===dec(p.minOut)+' '+b.symbol &&
    floor?.label==='If the second pool cannot fill, at least' && floor.detail===dec(p.minUsdm)+' USDm instead' &&
    first?.label==='First pool fee included ('+rate(x)+')' && first.detail===dec(fee(p.tokenAtomic,x))+' '+a.symbol &&
    second?.label==='Second pool fee at the USDm minimum ('+rate(y)+')' &&
    second.value==='$'+dec(fee(p.minUsdm,y)) && creator?.label==='Creator payment' &&
    creator.value==='$0.00000001' && creator.detail==='Maximum USDm debit $0.00100001' &&
    network?.label==='Network fee' && network.value==='$0.001';
}

// Isolated two-pool journey. During this movement nobody else trades, so
// the second pool's token decrease must be the exact spendable credit.
export function ionSwapDelivery(p,before,after,reply,prior,current) {
  if (!swapSnapshot(p,before) || !swapSnapshot(p,after) || !confirmedRead(reply) ||
      reply.accepted!==true || !digest(reply.order_id) || !confirmedRead(prior) || !confirmedRead(current) ||
      !Array.isArray(prior.orders) || !Array.isArray(current.orders) ||
      prior.orders.some(o=>o?.order_id===reply.order_id)) return false;
  const matches=current.orders.filter(o=>o?.order_id===reply.order_id);
  if (matches.length!==1) return false;
  const o=matches[0], credit=o.paid?.[0];
  if (!confirmedRead(o) || o.kind!==1 || o.token!==p.from || o.hop!==p.to || o.x!==p.tokenAtomic ||
      o.y!=='0' || o.shares!=='0' || o.final!==true || o.settled!==true || o.outcome!=='delivered' ||
      !Array.isArray(o.paid) || o.paid.length!==1 || credit?.asset!=='hop_token' ||
      !poolUnits(credit.atomic) || BigInt(credit.atomic)<BigInt(p.minOut)) return false;
  const delta=(a,b)=>BigInt(a)-BigInt(b);
  const [a,b,c,d]=[before.a.pool,before.b.pool,after.a.pool,after.b.pool];
  return delta(before.source.token,after.source.token)===BigInt(p.tokenAtomic) &&
    delta(before.source.usdm,after.source.usdm)===100001n &&
    delta(after.target.token,before.target.token)===BigInt(credit.atomic) &&
    delta(b.token_atomic,d.token_atomic)===BigInt(credit.atomic) &&
    delta(c.token_atomic,a.token_atomic)>0n && delta(a.usdm_atomic,c.usdm_atomic)>=BigInt(p.minUsdm) &&
    delta(d.usdm_atomic,b.usdm_atomic)>0n && c.shares===a.shares && d.shares===b.shares &&
    c.settled_through>=a.settled_through && d.settled_through>=b.settled_through;
}

function atomic(usd) {
  if (!Number.isFinite(usd) || usd <= 0) return null;
  const n = Math.round(usd * 1e8);
  return units(n) && n / 1e8 === usd ? n : null;
}

function networkUnits(id, amount) {
  const places = id === 'eth' ? 18 : id === 'xmr' ? 12 : id === 'sol' ? 9 : (id === 'zec' || id === 'sat') ? 8 : 0;
  if (!places || typeof amount !== 'string' || amount.length > 60 || !/^\d+(?:\.\d+)?$/.test(amount)) return null;
  const [whole, part = ''] = amount.split('.');
  if (part.length > places) return null;
  const value = BigInt(whole + part.padEnd(places, '0')).toString();
  if (value === '0' || (id === 'eth' ? BigInt(value) >= 1n << 128n : !ledgerAmount(value))) return null;
  return value;
}

// Read back the actual confirmation independently, before accepting it.
export function networkReview(records, id, to, amount, text) {
  if (records.length !== 1 || !to || !text) return false;
  const [row] = records, value = networkUnits(id, amount), ticker = id.toUpperCase();
  if (!value || row.cmd !== 'wallet_' + id + '_send_quote' || row.request?.to !== to ||
      row.request?.sendAtomic !== value || !accepted(row.reply) || row.reply.send_atomic !== value) return false;
  const shown = text.match(/([0-9.]+) (ETH|SOL|ZEC|XMR) to (\S+) on /);
  const fee = text.match(/At most ([0-9.]+) (ETH|SOL|ZEC|XMR)/);
  const debit = text.match(/([0-9.]+) (ETH|SOL|ZEC|XMR) including the network fee/);
  return shown?.[2] === ticker && shown[3] === to && networkUnits(id, shown[1]) === value &&
    fee?.[2] === ticker && typeof row.reply.fee_atomic === 'string' && networkUnits(id, fee[1]) === row.reply.fee_atomic &&
    text.includes('Maximum debit') && debit?.[2] === ticker &&
    networkUnits(id, debit[1]) === String(BigInt(value) + BigInt(row.reply.fee_atomic));
}

// Reconcile only the pending submission. The receipt has no final balance.
export function networkPublication(records, id, to, amount) {
  const value = networkUnits(id, amount);
  if (!value || records.length !== 2 || !to) return false;
  const [quote, send] = records, q = quote.reply, r = send.reply;
  if (value === '0' || quote.cmd !== 'wallet_' + id + '_send_quote' || send.cmd !== 'wallet_' + id + '_send' ||
      !records.every(row => accepted(row.reply) && row.request?.to === to && row.request?.sendAtomic === value) ||
      q?.send_atomic !== value || typeof q.fee_atomic !== 'string' || !/^[1-9]\d{0,38}$/.test(q.fee_atomic) ||
      send.request.feeAtomic !== q.fee_atomic || r?.verdict !== 'PUBLISHED' || r.sent_atomic !== value ||
      r.fee_atomic !== q.fee_atomic || typeof r.txid !== 'string') return false;
  if (id === 'zec' || id === 'xmr') return digest(r.txid) && ledgerAmount(value) && ledgerAmount(q.fee_atomic);
  return id === 'eth' ? r.txid.startsWith('0x') && digest(r.txid.slice(2)) :
    /^(?!1+$)[1-9A-HJ-NP-Za-km-z]{64,88}$/.test(r.txid);
}

// Runs in the browser so the checks see the user's locale and visible terms.
export function confirmationView(d) {
  const text = e => e?.getClientRects().length && getComputedStyle(e).visibility === 'visible' ? e.innerText.trim() : '';
  const warning = text(d.querySelector('#confirmCostWarning'));
  const recipients=d.querySelectorAll('.confirm-recipient');
  return {
    unique: document.querySelectorAll('[role="dialog"]').length === 1,
    locale: Intl.NumberFormat().resolvedOptions().locale,
    title: text(d.querySelector('#confirmCostTitle')),
    recipient: recipients.length===1 ? text(recipients[0]) : '',
    detail: text(d.querySelector('.confirm-detail')),
    warned: warning.length > 20 && /cannot be undone/.test(warning),
    dollars: /\$\s?\d/.test(text(d)),
    rows: [...d.querySelectorAll('.confirm-row')].map(r => ({
      label: text(r.querySelector('span')), value: text(r.querySelector('b')),
      detail: text(r.nextElementSibling?.matches('.confirm-detail') ? r.nextElementSibling : null)
    }))
  };
}

// Independently round the exact decimal price times the quoted satoshis up
// to cents (thousandths for sub-cent charges). No price means no dollar proof.
function bitcoinCost(price, sats) {
  const [whole, fraction = ''] = String(price).split('.');
  const n = BigInt(whole + fraction) * BigInt(sats), d = 10n ** BigInt(8 + fraction.length);
  const scale = n * 100n < d ? 1000n : 100n;
  const rounded = (n * scale + d - 1n) / d;
  const digits = scale === 1000n && rounded < 10n ? 3 : 2;
  return '$' + (rounded / scale).toLocaleString('en-US') + '.' +
    String(rounded % scale).padStart(scale === 1000n ? 3 : 2, '0').slice(0, digits);
}

const bitcoinAmount = (sats, locale) => (sats / 1e8).toLocaleString(locale, { maximumFractionDigits: 8 }) + ' BTC';

export function bitcoinReview(records, to, btc, view) {
  const quote = records[0], q = quote?.reply, principal = atomic(btc);
  if (!view?.unique || !view.warned || view.rows?.length !== 3 || !to || !principal ||
      records.length !== 1 || quote?.cmd !== 'wallet_btc_send_quote' || quote.request?.to !== to ||
      quote.request.btc !== btc || q?.send_sats !== principal || !units(q.fee_sats) || !q.fee_sats ||
      !units(q.change_sats) || !units(principal + q.fee_sats + q.change_sats) ||
      !units(q.fee_rate_sat_vb) || !q.fee_rate_sat_vb || !units(q.inputs) || !q.inputs ||
      !Number.isFinite(q.usd_per_btc) || q.usd_per_btc <= 0 || !/^\d+(?:\.\d+)?$/.test(String(q.usd_per_btc))) return false;
  const total = principal + q.fee_sats, amount = bitcoinAmount(principal, view.locale);
  const fee = q.fee_sats.toLocaleString(view.locale), change = q.change_sats.toLocaleString(view.locale);
  const expected = [
    ['You send', principal, amount + ' to ' + to + ' on Bitcoin'],
    ['Bitcoin network fee', q.fee_sats, fee + ' sats at ' + q.fee_rate_sat_vb + ' sat/vB. Change to this wallet is ' + change + ' sats.'],
    ['Total spent', total, bitcoinAmount(total, view.locale) + ' including the fee']
  ];
  return view.title === 'Send ' + amount && expected.every(([label, n, detail], i) =>
    view.rows[i]?.label === label && view.rows[i].detail === detail && view.rows[i].value === bitcoinCost(q.usd_per_btc, n));
}

export function bitcoinPending(records, to, btc, locale, status) {
  return bitcoinPublication(records, to, btc) && status === bitcoinAmount(atomic(btc), locale) +
    ' submitted on Bitcoin · confirmation pending · ' + records[1].reply.txid.slice(0, 16) + '…';
}

// A local submission receipt alone supplies no debit, delivery or finality verdict.
export function bitcoinPublication(records, to, btc) {
  if (records.length !== 2 || !to || !atomic(btc)) return false;
  const [quote, send] = records;
  const q = quote.reply, r = send.reply;
  return quote.cmd === 'wallet_btc_send_quote' && send.cmd === 'wallet_btc_send' &&
    records.every(row => row.request?.to === to && row.request?.btc === btc) &&
    q?.send_sats === atomic(btc) && units(q.fee_sats) && q.fee_sats > 0 && units(q.change_sats) &&
    send.request.sendSats === q.send_sats && send.request.feeSats === q.fee_sats &&
    send.request.changeSats === q.change_sats && r?.verdict === 'PUBLISHED' && digest(r.txid) &&
    r.sent_sats === q.send_sats && r.fee_sats === q.fee_sats && r.change_sats === q.change_sats;
}

// The one-note payment fixture has no opt-in charges. Compare the exact
// visible dollar strings to independently supplied integer units. Never
// infer the expected fee from the screen or from the payment receipt.
export function paymentConfirmation(view, { amount, to, feeAtomic, site }) {
  const principal = atomic(amount);
  if (!principal || !units(feeAtomic) || !feeAtomic || !units(principal + feeAtomic) ||
      typeof to !== 'string' || to.length < 18 || view?.warned !== true || view.rows?.length !== 3) return false;
  const dollars = n => {
    const digits = String(n).padStart(9, '0');
    const cents = digits.slice(-8).replace(/0+$/, '').padEnd(2, '0');
    return '$' + Number(digits.slice(0, -8)).toLocaleString('en-US') + '.' + cents;
  };
  const rows = [['You send', principal], ['Network fee', feeAtomic], ['Total', principal + feeAtomic]];
  const title = site ? site + ' asks you to send ' : 'Send ';
  return view.title === title + dollars(principal) &&
    view.recipient === to && view.detail === new Intl.NumberFormat(view.locale, {maximumFractionDigits:8}).format(potAmountText(principal)) + ' USDm' &&
    rows.every(([label, n], i) => view.rows[i]?.label === label && view.rows[i]?.value === dollars(n));
}

export function finalCash(balance, want) {
  return units(want) && confirmedRead(balance) && balance.balance_verified === true && balance.verdict === 'verified' &&
    balance.atomic === want && balance.final_atomic === want &&
    balance.pending_atomic === 0 && balance.settling_atomic === 0 &&
    balance.confirming_atomic === 0 && balance.pending_change_atomic === 0;
}

// Executed in the payee's browser. Compare the complete localized text.
// A pending-change headline cannot prove what the person can spend.
export function cashHomeMatches({want,final}) {
  if (!Number.isSafeInteger(want) || want<0) return false;
  const amount=document.getElementById('homeBalance'), sub=document.getElementById('homeBalanceSub');
  const visible=e=>e?.checkVisibility({visibilityProperty:true,opacityProperty:true});
  const digits=String(want).padStart(9,'0');
  const expected=new Intl.NumberFormat(undefined,{minimumFractionDigits:2,maximumFractionDigits:8})
    .format(digits.slice(0,-8)+'.'+digits.slice(-8));
  if (!visible(amount) || !visible(sub) || amount.innerText.trim()!==expected || /change confirming/.test(sub.innerText)) return false;
  if (!final) return true;
  const labels=sub.querySelectorAll('.bal-final');
  return labels.length===1 && visible(labels[0]) && labels[0].innerText===expected+' USDm final' &&
    /\blive\b/.test(sub.innerText) && !sub.querySelector('.bal-pending');
}

// Observe the first positive read without parsing localized display digits.
// This stage is allowed to precede finality. It cannot authorize a spend.
export function openingCredit(page, awaitCash, expected) {
  return awaitCash(b => confirmedRead(b) && b.balance_verified === true && b.verdict === 'verified' &&
    units(b.atomic) && b.atomic > 0 && (expected === undefined || b.atomic === expected) &&
    page.evaluate(cashHomeMatches,{want:b.atomic,final:false}));
}

// A fresh install with a single funding payment must show that exact
// unspent credit. Build the expected localized decimal from atomic digits.
export function cashHistoryMatches(want) {
  const credits = Array.isArray(want) ? want : [want];
  if (!credits.length || !credits.every(n=>Number.isSafeInteger(n) && n>0)) return false;
  const rows = document.querySelectorAll('#activityList .activity-row');
  if (rows.length !== credits.length) return false;
  const format = new Intl.NumberFormat(undefined,{minimumFractionDigits:2,maximumFractionDigits:8});
  const expected = credits.map(n=>{
    const digits = String(n).padStart(9,'0');
    return '+'+format.format(digits.slice(0,-8)+'.'+digits.slice(-8))+' USDm';
  });
  for (const row of rows) {
    const kind = row.querySelector('.activity-kind.k-in');
    const amount = row.querySelector('.activity-amt.in:not(.pending):not(.spent)');
    const detail = row.querySelector('.activity-meta');
    if (![kind,amount,detail].every(el=>el?.checkVisibility({visibilityProperty:true,opacityProperty:true}))) return false;
    const index = expected.indexOf(amount.innerText.trim());
    if (index<0 || kind.innerText !== 'Received' || !/(?:^| · )FINAL$/.test(detail.innerText.trim())) return false;
    expected.splice(index,1);
  }
  return !expected.length;
}

// A funded sender also has inbound notes. Check each outward payment
// separately, including repeated amounts, using only visible Activity text.
export function cashSentHistoryMatches({amounts, fee, recipient}) {
  const positive = n => Number.isSafeInteger(n) && n > 0;
  if (!Array.isArray(amounts) || !amounts.length || !amounts.every(positive) || !positive(fee) || !recipient) return false;
  const decimal = n => {
    const digits = String(n).padStart(9,'0');
    return digits.slice(0,-8)+'.'+digits.slice(-8);
  };
  const options = {minimumFractionDigits:2,maximumFractionDigits:8};
  const format = new Intl.NumberFormat(undefined,options);
  const price = new Intl.NumberFormat('en-US',options).format(decimal(fee));
  const expected = amounts.map(n=>'−'+format.format(decimal(n))+' USDm');
  const rows = document.querySelectorAll('#activityList .activity-row:has(.activity-amt.out,.activity-kind.k-out)');
  if (rows.length !== expected.length) return false;
  for (const row of rows) {
    const kind = row.querySelector('.activity-kind.k-out');
    const amount = row.querySelector('.activity-amt.out:not(.pending):not(.spent)');
    const detail = row.querySelector('.activity-meta');
    if (![kind,amount,detail].every(el=>el?.checkVisibility({visibilityProperty:true,opacityProperty:true}))) return false;
    const index = expected.indexOf(amount.innerText.trim());
    if (index < 0 || kind.innerText !== 'Sent' ||
        detail.innerText.trim() !== 'to '+recipient+' · sender input spent · Network fee $'+price) return false;
    expected.splice(index,1);
  }
  return !expected.length;
}

export async function siteOpening(page, awaitCash, remaining, want) {
  // Connection approval leaves the Browser tab active. A hidden balance
  // cannot confirm the payer's opening funds.
  await page.click('.nav-item[data-view="wallet"]',{timeout:remaining()});
  return awaitCash(async b => finalCash(b,want) &&
    await page.evaluate(cashHomeMatches,{want,final:true}),remaining());
}

// In this journey one fresh wallet holds one SAT note and no USDm.
// A local receipt is only a locator. Require the matching open position
// and check the change independently of the pool's quoted value.
export function earnSatRequest(records, note, terms, status) {
  if (!Array.isArray(records) || records.length !== 1 || !units(note) || note < 4 ||
      typeof terms !== 'string' || typeof status !== 'string') return false;
  const row = records[0], r = row?.reply, q = row?.request;
  const amount = String(Math.floor(note / 2)), label = satLabel(amount);
  if (row?.cmd !== 'wallet_earn_deposit' || q?.coin !== 'BTC' || q.sat !== label.slice(0,-4) ||
      !accepted(r) || r.coin !== 'BTC' || r.side !== 'sat' || r.amount_atomic !== amount ||
      typeof r.earn_id !== 'string' || !/^earn-[0-9a-f]{32}$/.test(r.earn_id) ||
      !terms.split('\n').some(s => s.trim() === label + ' from this wallet') ||
      !status.includes(label) || /uncertain|do not repeat/i.test(status)) return false;
  if (r.placed === true) return !Object.hasOwn(r,'preparing') && !Object.hasOwn(r,'waiting') &&
    status.startsWith('SAT deposit sent for') && status.includes('confirmation pending');
  if (r.placed !== false || r.preparing !== true) return false;
  if (!Object.hasOwn(r,'waiting')) return status.startsWith('Making a note of exactly this much SAT');
  return (r.waiting === 'deposit_batch' && status.startsWith('SAT deposit queued')) ||
    (r.waiting === 'moment' && status.startsWith('SAT deposit waits a moment'));
}

export function earnSatPosition(receipt, positions, text) {
  if (!Array.isArray(positions) || typeof receipt?.earn_id !== 'string' ||
      !/^earn-[0-9a-f]{32}$/.test(receipt.earn_id) || !ledgerAmount(receipt.amount_atomic) ||
      receipt.side !== 'sat' || receipt.coin !== 'BTC' || typeof text !== 'string') return false;
  const matches = positions.filter(p => p?.earn_id === receipt.earn_id), p = matches[0];
  return matches.length === 1 && p.status === 'open' && p.coin === receipt.coin &&
    p.deposited_sat_atomic === receipt.amount_atomic && p.deposited_coin_atomic === null &&
    [p.units_atomic,p.withdraw_sat_atomic,p.withdraw_coin_atomic,p.income_sat_atomic].every(ledgerAmount) &&
    p.units_atomic !== '0' && text.includes('BTC pool') && text.includes('deposited ' + satLabel(receipt.amount_atomic)) &&
    text.includes('Fees earned: ' + satLabel(p.income_sat_atomic));
}

export function earnSatChange(note, opening, current, display) {
  if (!units(note) || note < 4 || !finalCash(opening,0) || !finalCash(current,0)) return false;
  const change = String(note - Math.floor(note/2));
  return opening.spendable_sat_atomic === String(note) && current.spendable_sat_atomic === change &&
    typeof display === 'string' && display.trim().endsWith(' and ' + satLabel(change) + '.');
}

// The withdrawal executes at a later tick. Reconcile that actual payout
// and its income with the two holdings, never the last-price preview.
export function earnExitCredit(p, requests, before, after, balance, status) {
  if (!Array.isArray(requests) || requests.length !== 1 || !digest(p?.position_ref) ||
      p.status !== 'open' || !units(p.index) || !ledgerAmount(p.units_atomic) || p.units_atomic === '0' ||
      !units(p.coin_decimals) || p.coin_decimals > 18 || !p.coin || !finalCash(balance,0)) return false;
  const row=requests[0], r=row?.reply, paid=balance.final_earn_exit;
  if (row?.cmd !== 'wallet_earn_withdraw' || row.request?.index !== p.index || row.request.positionRef !== p.position_ref ||
      !accepted(r) || !((r.placed === true && r.waiting == null) ||
      (r.placed === false && typeof r.waiting === 'string' && r.waiting.trim())) ||
      ![r,paid].every(v=>v?.position_ref===p.position_ref && v.coin===p.coin && v.units_atomic===p.units_atomic) ||
      paid.coin_decimals !== p.coin_decimals || ![paid.share_sat_atomic,paid.income_sat_atomic,paid.coin_atomic].every(ledgerAmount) ||
      ![before,after].every(b=>b?.coin===p.coin && b.coin_decimals===p.coin_decimals &&
        ledgerAmount(b.sat_held_atomic) && ledgerAmount(b.coin_held_atomic))) return false;
  const sat=BigInt(paid.share_sat_atomic)+BigInt(paid.income_sat_atomic);
  const digits=paid.coin_atomic.padStart(p.coin_decimals+1,'0');
  const coin=p.coin_decimals===0 ? digits :
    (digits.slice(0,-p.coin_decimals)+'.'+digits.slice(-p.coin_decimals)).replace(/0+$/,'').replace(/\.$/,'');
  return sat > 0n && paid.coin_atomic !== '0' && balance.spendable_sat_atomic === after.sat_held_atomic &&
    BigInt(after.sat_held_atomic)-BigInt(before.sat_held_atomic)===sat &&
    BigInt(after.coin_held_atomic)-BigInt(before.coin_held_atomic)===BigInt(paid.coin_atomic) &&
    status === 'Withdrawal final · '+satLabel(String(sat))+' including '+satLabel(paid.income_sat_atomic)+
      ' in earnings, plus '+coin+' '+p.coin+' in this wallet.';
}

// One stake created from a fresh wallet. A zero-reward harvest is an
// observed no-op. It cannot prove a positive reward was paid.
export function stakeCash(records, amount, opening, balance, exited) {
  const value = atomic(amount);
  if (!value || !units(opening) || opening < value || records.length !== (exited ? 3 : 1)) return false;
  const [entry,claim,exit] = records;
  const s = entry?.reply;
  if (entry?.cmd !== 'wallet_stake' || entry.request?.amountUsdm !== amount || entry.request.lockTier !== 0 ||
      s?.published !== true || s.principal_atomic !== String(value) || s.reward_atomic !== '0' || s.fee_atomic !== '0') return false;
  if (!exited) return finalCash(balance,opening-value);
  const c=claim?.reply, u=exit?.reply;
  if (claim?.cmd !== 'wallet_claim_stake_reward' || exit?.cmd !== 'wallet_unstake' ||
      ![0,1].includes(c?.harvested) || c.requested !== c.harvested || c.fee_atomic !== '0' ||
      !ledgerAmount(c.reward_atomic) || (c.harvested === 0) !== (c.reward_atomic === '0') ||
      u?.unstaked !== 1 || u.requested !== 1 || u.fee_atomic !== '0' || u.pending_atomic !== '0' ||
      u.principal_atomic !== String(value) || !ledgerAmount(u.reward_atomic)) return false;
  return finalCash(balance,Number(BigInt(opening)+BigInt(c.reward_atomic)+BigInt(u.reward_atomic)));
}

// The merchant is fresh. Its protocol credit is gross, with the advertised
// interface fee accrued separately. A second read must leave the ledger unchanged.
export function merchantReceipt({ invoice, watch, before, after, repoll, credit, signed, previewText, feeShown, status }) {
  const amount = invoice?.amount_atomic;
  if (!units(amount) || !amount || !/^[0-9a-f]{32}$/i.test(invoice?.nonce || '') ||
      invoice.charge_id !== invoice.nonce || watch?.paid !== true || watch.final !== true ||
      watch.authorized !== false || watch.amount_atomic !== amount || watch.received_atomic !== amount ||
      !finalCash(credit, amount) || ![before, after, repoll].every(f => f?.pos_bps === 50 && ledgerAmount(f.owed_atomic))) return false;
  const fee = BigInt(amount) * BigInt(before.pos_bps) / 10000n;
  const label = value => {
    const [whole,fraction=''] = potAmountText(value).split('.');
    return BigInt(whole).toLocaleString('en-US') + '.' + fraction.padEnd(2,'0');
  };
  if (signed !== label(amount) || feeShown !== 'Merchant fee $' + label(fee) + ' · billed weekly' ||
      previewText !== 'Merchant fee $' + label(fee) + ' · Net after weekly fee $' + label(BigInt(amount) - fee) ||
      typeof status !== 'string' || !status.startsWith('✓ Paid · ' + signed + ' USDm · final · ')) return false;
  // FeeBook.add starts the week on the first positive accrual. Another
  // payment or another poll must never move that start into the future.
  if (![before, after, repoll].every(f => units(f.owed_since)) ||
      (before.owed_since || !fee ? after.owed_since !== before.owed_since : !after.owed_since) ||
      repoll.owed_since !== after.owed_since) return false;
  return BigInt(after.owed_atomic) - BigInt(before.owed_atomic) === fee && repoll.owed_atomic === after.owed_atomic;
}

// This check establishes publication only. Peer settlement and spendability are separate observations.
export function assetPublication(commands, { to, amount, tag, pieces, fee }) {
  const principal = atomic(amount);
  if (!principal || !to || commands.length !== 1) return false;
  const { cmd, request, reply } = commands[0];
  if (request?.to !== to || reply?.verdict !== 'PUBLISHED' || reply.atomic !== principal) return false;
  if (fee !== undefined && (!units(fee) || request.maxFeeAtomic !== fee)) return false;
  if (tag === undefined) {
    if (cmd !== 'wallet_send_sat' || request.amountSat !== amount) return false;
  } else if (!tag || cmd !== 'wallet_send_asset' || request.assetTagHex !== tag || request.atomic !== principal) {
    return false;
  }
  const count = reply.pieces === undefined ? 1 : reply.pieces;
  if (!units(count) || !count || (pieces !== undefined && count !== pieces) || !digest(reply.recipient_cm)) return false;
  if (reply.recipient_cms === undefined) return count === 1;
  const ids = reply.recipient_cms;
  return Array.isArray(ids) && ids.length === count && ids[count - 1] === reply.recipient_cm &&
    ids.every(id => typeof id === 'string' && digest(id)) && new Set(ids.map(id => id.toLowerCase())).size === count;
}

function recordedPayment(queue, request, id) {
  if (!accepted(queue) || !Array.isArray(queue.sends) || typeof id !== 'string' ||
      !/^[0-9a-f]{16}$/.test(id) || !request?.to) return null;
  const matches = queue.sends.filter(row => row?.id === id);
  const row = matches[0];
  if (matches.length !== 1 || !accepted(row) || row.state !== 'sent' || row.to !== request.to ||
      !units(row.atomic) || !row.atomic || row.atomic !== atomic(request.amountUsdm) ||
      !units(row.max_fee_atomic) || !row.max_fee_atomic || row.max_fee_atomic !== request.maxFeeAtomic ||
      !units(row.support_fee_atomic) || row.support_fee_atomic !== request.supportFeeAtomic ||
      row.admitted?.atomic !== String(row.atomic) || row.admitted.fee_atomic !== String(row.max_fee_atomic) ||
      row.admitted.pieces !== row.result?.inputs || !units(row.admitted.pieces) || !row.admitted.pieces ||
      atomic(row.result.sent_usdm) !== row.atomic || atomic(row.result.fee_usdm) !== row.max_fee_atomic) return null;
  return row.result;
}

export function paymentReceipt(command, queue) {
  let result = command?.reply;
  if (result?.queued === true) {
    if (!accepted(result) || result.ok !== true || result.status !== 'settling') return null;
    result = recordedPayment(queue, command.request, result.id);
  }
  return accepted(result) && result.status === 'pending' &&
    (!Object.hasOwn(result,'queued') || result.queued === false) && digest(result.tx_hash) &&
    digest(result.nullifier_hex) && digest(result.recipient_cm) ? result : null;
}

// One fresh payer and one Max press. The disk row after reopening must
// match the already checked debit. This cannot attest recipient finality.
export function reopenedMaxPayment(queue, command, original) {
  if (!original || command?.request?.supportFeeAtomic !== 0 || queue?.sends?.length !== 1 ||
      !paymentReceipt(command,queue)) return false;
  const saved = recordedPayment(queue,command.request,queue.sends[0]?.id);
  const result = paymentReceipt({reply:saved});
  return !!result && result.inputs === 1 && result.change_usdm === 0 &&
    ['tx_hash','nullifier_hex','recipient_cm'].every(k=>result[k] === original[k]);
}

// Compare the visible line separately from the core balance. Max, a rounded
// headline and a pending change estimate cannot stand in for spendable funds.
export function cashSpendableShown(view, expected) {
  return units(expected) && view?.visible === true && view.asset === 'USDM' && view.draft === '' &&
    view.line === 'Spendable ' + potAmountText(expected) + ' USDm';
}

// A sold-out token disappears from the picker. SAT is always listed.
// The exact debit in the core and the new Send display must both agree.
export function assetSpendableShown(view, tag, symbol, expected) {
  if (!units(expected) || !symbol || view?.visible !== true || view.draft !== '' || view.to !== '' || view.max) return false;
  const asset = tag === undefined ? 'SAT' : 'tag:' + tag;
  if (tag !== undefined && !expected && view.asset === 'USDM') {
    return view.listed === false && !view.tag && view.ticker === 'USDm';
  }
  return view.asset === asset && (view.tag || undefined) === tag && view.ticker === symbol &&
    view.line === 'Spendable ' + potAmountText(expected) + ' ' + symbol;
}

export function sendForm(page, tag) {
  return page.evaluate(tag => {
    const field = document.getElementById('sendAmountField'), picker = document.getElementById('sendAsset');
    const line = field?.querySelector('.amt-avail');
    return {visible:line?.checkVisibility({visibilityProperty:true}), max:line?.dataset.max,
      line:line?.innerText.split('≈')[0].trim(), ticker:field?.dataset.ticker, tag:field?.dataset.tag,
      asset:picker?.value, listed:picker && [...picker.options].some(o => o.value === 'tag:' + tag),
      draft:document.getElementById('sendAmount')?.value, to:document.getElementById('sendTo')?.value};
  }, tag);
}

export function potSpendable(page, receipt, deadline) {
  return sendCashAndSat(page,receipt?.change_atomic,receipt?.sat_atomic,deadline);
}

// Check both amounts on the same Send page without sending anything.
// Callers supply the expected totals after the purchase or return.
export async function sendCashAndSat(page, cashUnits, satUnits, deadline) {
  if (!ledgerAmount(cashUnits) || !ledgerAmount(satUnits) ||
      !units(deadline) || deadline <= Date.now()) return false;
  const remaining = () => {
    const timeout = deadline - Date.now();
    if (timeout <= 0) throw Error('Send balance observation expired');
    return {timeout};
  };
  const select = async asset => {
    await page.selectOption('#sendAsset', asset, remaining());
    await page.locator('#sendAmountField .amt-avail b').waitFor(remaining());
    return sendForm(page);
  };
  try {
    await page.click('.nav-item[data-view="send"]', remaining());
    const cash = await select('USDM');
    if (!cashSpendableShown(cash, Number(cashUnits)) || cash.to !== '' || cash.max ||
        cash.tag || cash.ticker !== 'USDm') return false;
    const sat = await select('SAT');
    return Date.now() < deadline && assetSpendableShown(sat, undefined, 'SAT', Number(satUnits));
  } catch (_) { return false; }
}

// The fixture starts with one note. Its next payment spends the first payment's
// change. Each poll must establish all conditions together, even if an earlier
// poll reported one of these observations.
export function paymentDebit({ to, amount, before, feeAtomic, command, queue, balance, status, observe }) {
  const receipt = paymentReceipt(command, queue);
  const principal = atomic(amount);
  if (!receipt || !to || command.request?.to !== to || command.request.amountUsdm !== amount ||
      !principal || atomic(receipt.sent_usdm) !== principal || !units(before) || !units(feeAtomic) ||
      !feeAtomic || command.request.maxFeeAtomic !== feeAtomic || command.request.supportFeeAtomic !== 0 || receipt.inputs !== 1) return null;
  const fees = feeAtomic * receipt.inputs;
  if (!units(fees) || atomic(receipt.fee_usdm) !== fees) return null;
  observe?.('fee and recipient match the request');
  const change = before - principal - fees;
  if (!units(change) || (change === 0 ? receipt.change_usdm !== 0 : atomic(receipt.change_usdm) !== change)) return null;
  observe?.('reported change matches the debit');
  const settled = finalCash(balance, change);
  if (settled) observe?.('exact final change is verified');
  const spent = confirmedRead(status) && status.confirmed === true && status.verdict === true &&
    status.inputs === receipt.inputs && status.sent_atomic === String(principal);
  if (spent) observe?.('spent input is confirmed');
  return settled && spent ? change : null;
}

// Match the visible confirmation against the native units on the saved
// order before the simulator funds it. This cannot establish a later mint.
function depositReviewTerms(text, amount, asset) {
  if (typeof text !== 'string' || !['BTC','XMR'].includes(asset)) return false;
  const unit = asset === 'BTC' ? 100000000n : 1000000000000n;
  const value = exactUnits(amount,unit);
  const amounts = [...text.matchAll(/^([0-9.]+) (BTC|XMR) at about \$/gm)];
  const mints = [...text.matchAll(/^([0-9.]+) USDm \([0-9.]+% reserve backing\)$/gm)];
  const fees = [...text.matchAll(/Wallet fee \(0\.10%, once the deposit mints\)\s*\$([\d,.]+)(?=\s|$)/g)];
  if (!value || amounts.length !== 1 || amounts[0][1] !== amount || amounts[0][2] !== asset ||
      mints.length !== 1 || fees.length !== 1) return false;
  const mint = exactUnits(mints[0][1],100000000n);
  const fee = exactUnits(fees[0][1].replaceAll(',',''),100000000n);
  if (!mint || fee !== mint / 1000n) return false;
  const sweep = text.match(/Sweep fee included in deposit\s*\$[\d,.]+\s+([0-9.]+) BTC\b/);
  if (mint > BigInt(Number.MAX_SAFE_INTEGER) || value > 0xffffffffffffffffn) return false;
  const terms = {mint:Number(mint), deposit:String(value), decimals:unit.toString().length-1};
  if (asset === 'XMR') return !text.includes('Sweep fee') && terms;
  const included = sweep && exactUnits(sweep[1],unit);
  return !!included && included < value && terms;
}

export function depositReviewMatches(text, amount, asset) {
  return !!depositReviewTerms(text,amount,asset);
}

// Only the fresh-install journey starts with no cash and one external
// deposit. Use its original terms even when there is a newer price mark.
export function restoredMintTarget(order, receipt) {
  const {text,amount,asset,swapId,address,opening} = order || {};
  const terms = depositReviewTerms(text,amount,asset);
  const {status,...details} = receipt || {};
  const quote = details.deposit_quote;
  if (!terms || !finalCash(opening,0) || typeof swapId !== 'string' || !swapId.trim() ||
      typeof address !== 'string' || !address.trim() || !confirmedRead(details) || status !== 'minted' ||
      details.swap_id !== swapId || details.asset !== asset || details.deposit_address !== address ||
      details.coin_atomic != null || details.then_pay != null || details.reclaim != null ||
      quote?.asset !== asset || quote.atomic !== terms.deposit || quote.decimals !== terms.decimals ||
      details.deposit_atomic !== Number(terms.deposit) || !units(details.mint_height) || !details.mint_height ||
      details.credit_final !== true || details.credit_atomic !== String(terms.mint) ||
      details.usdm_out !== terms.mint/1e8) return null;
  return terms.mint;
}

export async function restoredOrder(page,invoke,text,asset,amount,address) {
  const ids = await page.locator('#buyRows .swap-idbar b').allTextContents();
  if (ids.length !== 1 || !ids[0].trim() || !depositReviewMatches(text,amount,asset)) return null;
  const opening = await invoke('wallet_balance').catch(()=>null);
  return finalCash(opening,0) ? {text,asset,amount,address,swapId:ids[0].trim(),opening} : null;
}

export async function restoredMintVisible(page,invoke,order,timeout) {
  const ids = await page.locator('#buyRows .swap-idbar b').allTextContents();
  if (ids.length !== 1 || ids[0].trim() !== order.swapId) return false;
  const receipt = await invoke('wallet_swap_status',{swapId:order.swapId}).catch(()=>null);
  const want = restoredMintTarget(order,receipt);
  if (want == null) return false;
  const status = page.locator('#buyRows #buyCreditStatus');
  if (await status.count() !== 1 || !await status.isVisible()) return false;
  const label = (await status.innerText()).match(/^✓ Minted — ([0-9.]+) USDm final in your wallet\./);
  if (!label || exactUnits(label[1],100000000n) !== BigInt(want)) return false;
  const wallet = page.locator('.nav-item[data-view="wallet"]:visible, .m-bar-item[data-go="wallet"]:visible');
  await wallet.click({timeout:Math.min(timeout,2000)});
  const visible = await page.waitForFunction(cashHomeMatches,{want,final:true},{timeout,polling:100})
    .then(async handle=>{await handle.dispose();return true;},()=>false);
  return visible && finalCash(await invoke('wallet_balance').catch(()=>null),want);
}

function unitOf(holding) {
  const unit = holding?.atomic_unit;
  return typeof unit === 'string' && /^10{0,18}$/.test(unit) ? BigInt(unit) : null;
}

function exactUnits(quantity, unit) {
  if (!unit || !/^(0|[1-9]\d{0,19})(\.\d{1,18})?$/.test(String(quantity))) return null;
  const [whole, fraction = ''] = String(quantity).split('.');
  const divisor = 10n ** BigInt(fraction.length);
  const scaled = BigInt(whole + fraction) * unit;
  return scaled % divisor === 0n ? scaled / divisor : null;
}

// Native chain balances arrive as decimal integer strings. A display rounded
// to eight places cannot distinguish a one-wei difference.
export function nativeSpendable(coin, holding) {
  if (!coin || holding?.coin !== coin) return null;
  const spendable = holding['spendable_' + coin.toLowerCase()];
  const raw = holding.spendable_atomic;
  if (!unitOf(holding) || typeof raw !== 'string' || !/^(0|[1-9]\d{0,38})$/.test(raw)) return null;
  return Number.isFinite(spendable) && spendable >= 0 ? BigInt(raw) : null;
}

// A fresh wallet should see the transfer before it can spend it. Compare the
// on-screen amount as well as the integer balance returned by the wallet.
export function etherCredit(holding, address, quantity, pending, amountText, status) {
  const unit = 10n ** 18n;
  const expected = exactUnits(quantity, unit);
  if (!address || !expected || holding?.receive_address !== address || unitOf(holding) !== unit ||
      holding.outgoing_pending !== false || typeof pending !== 'boolean') return false;
  const amount = Number(quantity);
  const shown = amount.toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' ETH';
  return amountText === shown && holding.eth === amount &&
    nativeSpendable('ETH', holding) === (pending ? 0n : expected) &&
    holding.spendable_eth === (pending ? 0 : amount) && holding.arriving_eth === (pending ? amount : 0) &&
    status === (pending ? shown + ' arriving — spendable once Ethereum finalizes it' : 'On Ethereum, held by the key of your 24 words');
}

// The paired wallets each own one output at these observations. The
// exact spendable integer must agree with the locked/unlocked UI state.
export function moneroHolding(h, address, atomic, locked, amount, sub, locale) {
  if (!address || h?.receive_address !== address || !Number.isSafeInteger(atomic) || atomic <= 0 ||
      typeof locked !== 'boolean' || unitOf(h) !== 1000000000000n) return false;
  const xmr = atomic / 1e12;
  const shown = xmr.toLocaleString(locale, {maximumFractionDigits:12}) + ' XMR';
  return amount === shown && h.xmr === xmr && h.spendable_xmr === (locked ? 0 : xmr) &&
    h.arriving_xmr === (locked ? xmr : 0) && nativeSpendable('XMR', h) === (locked ? 0n : BigInt(atomic)) &&
    sub === (locked ? shown + ' unlocking — Monero spends it after 10 confirmations'
      : 'On Monero, held by the keys of your 24 words');
}

// This journey funds one new shielded address with exactly one ZEC. Keep
// the QR input, native reply and displayed address tied to that same wallet.
export function zcashReceive(h, address, uri) {
  return typeof address === 'string' && /^u(regtest|test)?1[0-9a-z]{60,}$/.test(address) &&
    confirmedRead(h) && h.receive_address === address && uri === 'zcash:' + address && unitOf(h) === 100000000n &&
    nativeSpendable('ZEC', h) === 0n && h.zec === 0 && h.spendable_zec === 0 && h.arriving_zec === 0;
}

function scannedZcash(h, address, expected, amount, sub, locale) {
  const zec = Number(expected) / 1e8;
  return !!address && confirmedRead(h) && h.receive_address === address && unitOf(h) === 100000000n &&
    nativeSpendable('ZEC', h) === expected && h.zec === zec && h.spendable_zec === zec &&
    h.arriving_zec === 0 && h.outgoing_pending !== true && units(h.tip) && h.tip > 0 &&
    units(h.scanned_height) && h.scanned_height >= h.tip &&
    amount === zec.toLocaleString(locale, {maximumFractionDigits:8}) + ' ZEC' && sub === 'On Zcash, held by the key of your 24 words';
}

export function zcashHolding(h, address, amount, sub, locale) {
  return scannedZcash(h, address, 100000000n, amount, sub, locale);
}

// A different installation begins empty and never submits a transaction.
// The simulated chain must independently bind the incoming note to this send.
export function zcashCredit(before, after, address, view) {
  return zcashReceive(before,address,'zcash:'+address) && units(before.scanned_height) &&
    units(before.tip) && before.tip > 0 && before.scanned_height >= before.tip && after?.tip > before.scanned_height &&
    view?.available === '0.25 ZEC' && scannedZcash(after,address,25000000n,view.amount,view.sub,view.locale);
}

// This isolated journey has one funded note and one payment. Read change
// from a later scan and both screens. This cannot attest the payee's credit.
export function zcashChange(records, to, send, before, after, view) {
  if (!Array.isArray(view?.opening) || view.opening.length !== 3 || !networkPublication(records, 'zec', to, send) ||
      !scannedZcash(before, before?.receive_address, 100000000n, ...view.opening) ||
      !(after?.tip > before.scanned_height)) return false;
  const debit = BigInt(records[1].reply.sent_atomic) + BigInt(records[1].reply.fee_atomic);
  const expected = nativeSpendable('ZEC', before) - debit;
  return expected > 0n && view.available === zecAmount(String(expected)) &&
    scannedZcash(after, before.receive_address, expected, view.amount, view.sub, view.locale);
}

function zecAmount(raw) {
  const digits = raw.padStart(9, '0');
  return (digits.slice(0, -8) + '.' + digits.slice(-8)).replace(/0+$/, '').replace(/\.$/, '') + ' ZEC';
}

export function zcashReview(records, to, amount, text, view) {
  if (!networkReview(records, 'zec', to, amount, text) || !view?.unique || !view.warned || view.rows?.length !== 3) return false;
  const q = records[0].reply, [payment, fee, total] = view.rows;
  const dollars = (usd, cost) => {
    if (usd === null) return 'No dollar price available';
    if (!Number.isFinite(usd) || usd <= 0) return null;
    const digits = usd < 0.01 && !(cost && usd > 0.009) ? 3 : 2;
    return usd.toLocaleString('en-US', { style:'currency', currency:'USD', roundingMode:cost ? 'ceil' : 'halfExpand',
      minimumFractionDigits:digits, maximumFractionDigits:digits });
  };
  const debit = BigInt(q.send_atomic) + BigInt(q.fee_atomic);
  const price = q.send_usd == null || q.fee_usd == null ? null : q.send_usd + q.fee_usd;
  return debit <= 100000000n && view.title === 'Send ' + zecAmount(q.send_atomic) &&
    payment.label === 'You send' && payment.detail === zecAmount(q.send_atomic) + ' to ' + to + ' on Zcash' &&
    payment.value === dollars(q.send_usd, false) && fee.label === 'Zcash network fee' &&
    fee.detail === 'At most ' + zecAmount(q.fee_atomic) && fee.value === dollars(q.fee_usd, true) &&
    total.label === 'Maximum debit' && total.detail === zecAmount(String(debit)) + ' including the network fee' &&
    total.value === dollars(price, true);
}

// The final recipient balance and the sender's change require separate reads.
export function zcashPending(records, to, amount, status) {
  if (!networkPublication(records, 'zec', to, amount)) return false;
  const r = records[1].reply;
  const debit = BigInt(r.sent_atomic) + BigInt(r.fee_atomic);
  return debit <= 100000000n &&
    status === zecAmount(r.sent_atomic) + ' submitted on Zcash · confirmation pending · ' + r.txid.slice(0, 18) +
      '… · Maximum debit ' + zecAmount(String(debit)) + ' including the network fee';
}

export function bitcoinHolding(h, sats, pending, amount, sub) {
  if (!units(sats) || !sats || typeof pending !== 'boolean' || h?.atomic_unit !== '100000000') return false;
  const shown = (sats / 1e8).toLocaleString(undefined, { maximumFractionDigits: 8 }) + ' BTC';
  const available = pending ? 0 : sats;
  return amount === shown && h.sats === sats && h.btc === sats / 1e8 && h.arriving_sats === sats - available &&
    h.spendable_sats === available && h.spendable_btc === available / 1e8 &&
    nativeSpendable('BTC', h) === BigInt(available) && sub === (pending
      ? shown + ' arriving — spendable at its first Bitcoin confirmation'
      : 'On Bitcoin, held by the keys of your 24 words');
}

export function nativeTransfer({ from, to, quantity, source, spent, destination, received, count = 1 }, funding) {
  const [a, b, c, d] = [nativeSpendable(from, source), nativeSpendable(from, spent),
    nativeSpendable(to, destination), nativeSpendable(to, received)];
  const unit = unitOf(source), amount = exactUnits(quantity, unit);
  if (from === to || [a, b, c, d].some(x => x === null) || unit !== unitOf(spent) ||
      unitOf(destination) !== unitOf(received) || !units(count) || !count || !amount || d <= c) return false;
  if (funding === undefined) return a - b >= amount * BigInt(count);
  // A sub-piece remainder stays in the source wallet. Validate the full request
  // before comparing balances with its deposits. Check fees and delivery separately.
  if (!Array.isArray(funding?.targets) || funding.targets.length !== count || !funding.targets.includes(to)) return false;
  const { commands, targets, coins, history } = funding;
  const matched = matchedDeposits(commands, from, targets, quantity, coins, history);
  return !!matched && unit % matched.unit === 0n && a - b >= matched.deposits * (unit / matched.unit);
}

// For this route a balance increase alone could be an unrelated payment.
// The scan assigns only confirmed, still unspent outputs to this order.
// The BTC fee and independent chain finality require separate peer evidence.
export function bitcoinPoolCredit(route, commands, coins, history) {
  if (route?.from !== 'XMR' || route.to !== 'BTC' || !nativeTransfer(route) ||
      !mintedOrders(commands, 'XMR', ['BTC'], route.quantity, coins, history)) return false;
  const {source, spent, destination, received} = route;
  const reply = commands[0].reply, delivery = received.pool_delivery;
  const row = history.find(h => h?.swap_id === reply.swap_id);
  if (source.atomic_unit !== '1000000000000' || destination.atomic_unit !== '100000000' ||
      row.coin_atomic !== Number(exactUnits(route.quantity, unitOf(source))) ||
      !digest(reply.txid) || !ledgerAmount(reply.fee_piconero) || reply.fee_piconero === '0' ||
      reply.fee_xmr !== Number(reply.fee_piconero) / 1e12 || delivery?.swap_id !== row.swap_id ||
      delivery.coin !== 'BTC' || ![delivery.gross_atomic, delivery.retained_atomic, delivery.credited_atomic].every(ledgerAmount) ||
      [destination, received].some(h => h.arriving_sats !== 0 || !units(h.spendable_sats) ||
        String(h.spendable_sats) !== h.spendable_atomic || h.spendable_btc !== h.spendable_sats / 1e8)) return false;
  const net = BigInt(delivery.credited_atomic);
  return net > 0n && net + BigInt(delivery.retained_atomic) <= BigInt(delivery.gross_atomic) &&
    nativeSpendable('XMR', source) - nativeSpendable('XMR', spent) === BigInt(row.deposit_atomic) + BigInt(reply.fee_piconero) &&
    nativeSpendable('BTC', received) - nativeSpendable('BTC', destination) === net;
}

// Match the last reviewed quote, the only submission and a unique history
// row. A recorded refund still needs an independent destination credit.
export function refundRecorded(requests, rows, id, asset, closed = false) {
  if (!id || !Array.isArray(rows) || !Array.isArray(requests) ||
      requests.filter(r => r.cmd === 'wallet_reclaim_deposit').length !== 1) return false;
  const selected = rows.filter(r => r?.swap_id === id);
  const order = selected[0], quote = requests.at(-2), send = requests.at(-1);
  if (selected.length !== 1 || order.asset !== asset || quote?.cmd !== 'wallet_reclaim_deposit_quote' ||
      send?.cmd !== 'wallet_reclaim_deposit' || ![quote,send].every(r => r.request?.swapId === id &&
      r.reply?.swap_id === id && r.reply.asset === asset) || order.status !== (closed ? 'reclaimed' : 'reclaiming')) return false;
  const q = quote.reply, r = send.reply;
  if (q.opens_in_blocks !== 0) return false;
  if (asset === 'XMR') {
    const w = order.xmr_way_back;
    return q.asked === false && q.fee_from_amount === true && units(q.fee_piconero) && q.fee_piconero > 0 &&
      ledgerAmount(q.amount_atomic) && BigInt(q.amount_atomic) > BigInt(q.fee_piconero) &&
      r.reclaiming === true && q.amount_atomic === r.amount_atomic && units(q.piconero) &&
      String(q.piconero) === q.amount_atomic && q.piconero === r.piconero && order.deposit_atomic === q.piconero &&
      w?.reclaim_atomic === q.piconero && q.to === w.refund_to && r.to === q.to && /^[0-9A-Za-z]{95}$/.test(q.to);
  }
  return asset === 'BTC' && q.dust === false && units(q.confirmations) && q.refund_blocks === 1008 &&
    q.confirmations >= q.refund_blocks && typeof r.to === 'string' && r.to.length > 0 &&
    units(q.sats) && units(q.keep_sats) && q.keep_sats > 0 && units(q.fee_sats) && q.fee_sats > 0 &&
    q.sats - q.fee_sats === q.keep_sats && r.reclaimed === true && r.sats === q.keep_sats &&
    r.fee_sats === q.fee_sats && digest(r.txid) && Array.isArray(order.reclaim) && order.reclaim[1] === r.txid;
}

// Each confirmed click can fund several orders. This verifies the deposit
// stage only. It does not attest the final destination transfer.
export function mintedOrders(commands, from, targets, quantity, coins, history) {
  return !!matchedDeposits(commands, from, targets, quantity, coins, history);
}

function matchedDeposits(commands, from, targets, quantity, coins, history) {
  let deposits = 0n;
  if (!Array.isArray(coins) || !Array.isArray(targets) || typeof from !== 'string') return false;
  const rows = coins.filter(c => c?.sym === from && c.pool === true);
  const decimals = rows?.[0]?.decimals;
  if (rows?.length !== 1 || !units(decimals) || decimals > 18 || !Array.isArray(history) ||
      !Array.isArray(commands) || commands.length !== targets.length || !targets.length ||
      new Set(targets).size !== targets.length) return false;
  const unit = 10n ** BigInt(decimals);
  const amount = exactUnits(quantity, unit);
  if (!amount || !from) return false;
  const key = from.toLowerCase(), ids = new Set(), txs = new Set();
  for (const to of targets) {
    const selected = commands.filter(c => c?.request?.to === to);
    if (selected.length !== 1 || !to || from === to) return false;
    const { cmd, request, reply } = selected[0];
    if (cmd !== 'wallet_' + key + '_swap' || exactUnits(request[key], unit) !== amount ||
        reply?.verdict !== 'PUBLISHED' || reply.to !== to) return false;
    const split = Array.isArray(reply.pieces);
    const pieces = split ? reply.pieces : [reply];
    let total = 0n;
    for (const p of pieces) {
      if (typeof p?.swap_id !== 'string' || !p.swap_id.trim() || typeof p.txid !== 'string' || !p.txid.trim() ||
          ids.has(p.swap_id) || txs.has(p.txid)) return false;
      ids.add(p.swap_id);
      txs.add(p.txid);
      const matched = history.filter(row => row?.swap_id === p.swap_id);
      const row = matched[0];
      if (matched.length !== 1 || row.asset !== from || row.status !== 'minted' ||
          !units(row.mint_height) || row.mint_height === 0 || !units(row.coin_atomic) ||
          !row.coin_atomic || !units(row.deposit_atomic) || row.deposit_atomic < row.coin_atomic ||
          (row.funded_txid != null && row.funded_txid !== p.txid) ||
          (split && BigInt(row.coin_atomic) !== exactUnits(p.piece, unit))) return false;
      total += BigInt(row.coin_atomic);
      deposits += BigInt(row.deposit_atomic);
    }
    // The wallet sends only whole standard pieces. Recompute its exact split
    // from the registry before accepting a residual left in the source wallet.
    // A missing deposit can never become change merely by reporting it as kept.
    const kept = reply['kept_' + key];
    if (kept === undefined) {
      if (total !== amount) return false;
      continue;
    }
    const sizes = rows[0].deposit_pieces;
    if (!split || !pieces.length || !Array.isArray(sizes) || !sizes.length ||
        !Number.isFinite(kept) || kept < 0 || !Number.isSafeInteger(Number(amount))) return false;
    let left = amount, index = 0, larger;
    for (let i = sizes.length - 1; i >= 0; i--) {
      if (typeof sizes[i] !== 'string' || !/^[1-9]\d{0,19}$/.test(sizes[i])) return false;
      const size = BigInt(sizes[i]);
      if (larger !== undefined && size >= larger) return false;
      larger = size;
      const count = left / size;
      if (count > BigInt(pieces.length - index)) return false;
      for (let j = 0; j < Number(count); j++) {
        if (exactUnits(pieces[index++].piece, unit) !== size) return false;
      }
      left %= size;
    }
    if (index !== pieces.length || total + left !== amount || kept !== Number(left) / Number(unit)) return false;
  }
  return { deposits, unit };
}

// Read the exact displayed amount. A missing or stale balance cannot supply
// a zero baseline. Earn renders the book's lossless decimal string.
export function potHeld(text) {
  const match = typeof text === 'string' && text.match(/ BTC on this chain and (0|[1-9]\d{0,11}|[1-9]\d{0,2}(?:,\d{3}){1,3})(?:\.(\d{1,8}))? SAT\.$/);
  if (!match) return null;
  const units = BigInt(match[1].replaceAll(',', '') + (match[2] || '').padEnd(8, '0'));
  return ledgerAmount(String(units)) ? units : null;
}

function potAmountText(value) {
  const n = BigInt(value);
  return (n / 100000000n).toString() + ('.' + (n % 100000000n).toString().padStart(8,'0')).replace(/0+$/,'').replace(/\.$/,'');
}

export function satChipMatches(value, amount) {
  return ledgerAmount(value) && value!=='0' && networkUnits('sat',amount)===value;
}

export function satSaleReview(amount, to, text, records=null) {
  const value=networkUnits('sat',amount);
  if (!value || typeof text!=='string' || !text.includes('Sell SAT for BTC')) return false;
  const lines=text.split('\n').map(s=>s.trim()), qty=satLabel(value);
  const fee=String((BigInt(value)*131n+65535n)/65536n);
  if (!text.includes('Included pool fee') || !lines.includes(satLabel(fee)+' if filled')) return false;
  const one=lines.some(s=>s.startsWith(qty+' — ') && s.endsWith('no USDm fee'));
  if ((!one && !lines.includes(qty)) || !(to ? lines.some(s=>s.endsWith('to '+to)) :
      one && text.includes('one whole note') && text.includes('in this wallet, under your own'))) return false;
  if (records===null) return true;
  const req=records[0]?.request, r=records[0]?.reply;
  return records.length===1 && req?.sat===potAmountText(value) && req.coin==='BTC' && req.payoutTo===to &&
    req.oneNote===one && req.poolFeeAtomic===fee && accepted(r) && r.fee_if_filled_atomic===fee &&
    r.coin==='BTC' && r.payout_to===to && r.amount_atomic===value &&
    ((r.placed===true && r.preparing==null && r.waiting==null) ||
      (r.placed===false && r.preparing===true && (['moment','deposit_batch'].includes(r.waiting) || (!one && r.waiting==null))));
}

// Verify the deposit before the controlled Bitcoin journey uses the
// instruction. The custodial sweep is included exactly once.
export function borrowOpening(book, band, view) {
  if (!accepted(book) || !Array.isArray(book.options) || !ledgerAmount(book.price_word) ||
      !Number.isInteger(band) || !view?.unique || view.rows?.length!==6) return null;
  const choices=book.options.filter(x=>x?.l===0 && x.k===band);
  const q=choices[0]?.offer;
  if (choices.length!==1 || q?.l!==0 || q.k!==band || q.principal_atomic!=='1000000000' ||
      q.fee_atomic!=='1000000' || q.cash_bps!==10 || q.rate_bps!==200 || q.scale!=='1000000' ||
      ![q.deposit_sats,q.sweep_sats,q.collateral_sats,q.liquidation_word].every(s=>ledgerAmount(s) && s!=='0') ||
      BigInt(q.liquidation_word)>BigInt(book.price_word) ||
      BigInt(q.deposit_sats)!==BigInt(q.collateral_sats)+BigInt(q.sweep_sats)) return null;
  const money = value=>{
    const [whole,fraction='']=potAmountText(value).split('.');
    return '$'+BigInt(whole).toLocaleString('en-US')+'.'+fraction.padEnd(2,'0');
  };
  const mark=sats=>money((BigInt(sats)*BigInt(book.price_word)+500000n)/1000000n);
  const coin=sats=>sats.padStart(9,'0').slice(0,-8)+'.'+sats.padStart(9,'0').slice(-8)+' BTC';
  const rows=[
    ['You deposit',mark(q.deposit_sats),coin(q.deposit_sats)+' at the current Bitcoin price'],
    ['Included Bitcoin network fee',mark(q.sweep_sats),coin(q.sweep_sats)+' to move the deposit into custody'],
    ['You receive','$10.00','10 USDm against '+coin(q.collateral_sats)+' in collateral'],
    ['Interest','$0.20','2% a year, charged only when you repay'],
    ['Wallet fee (0.10%, once the deposit mints)','$0.01'],
    ['Liquidation price',money(BigInt(q.liquidation_word)*100n)]
  ];
  return rows.every(([label,value,detail],i)=>view.rows[i]?.label===label && view.rows[i].value===value &&
    (!detail || view.rows[i].detail===detail)) ? q : null;
}

export function borrowInstruction(orders, terms, card) {
  const request=orders[0]?.request, r=orders[0]?.reply;
  return orders.length===1 && !!terms && accepted(r) && typeof r.swap_id==='string' && !!r.swap_id.trim() &&
    request?.l===terms.l && request.k===terms.k && Object.keys(terms).every(k=>
      request.reviewed?.[k]===terms[k] && r.offer?.[k]===terms[k]) &&
    typeof card?.btc_address==='string' && card.btc_address===r.deposit_address &&
    typeof card.btc==='number' && atomic(card.btc)===Number(terms.deposit_sats);
}

// The controlled loan is 10 USDm. Compare the open loan and the actual
// confirmation before allowing the journey to accept the dialog.
export function borrowReview(open, snapshot, address, view) {
  const position = snapshot?.positions?.[0], q = position?.repayment;
  if (!accepted(open) || !accepted(snapshot) || snapshot.positions?.length !== 1 ||
      typeof open.swap_id !== 'string' || !open.swap_id || open.swap_id !== position?.swap_id ||
      position.status !== 'minted' || !address || !view?.unique || view.rows?.length !== 6 ||
      q?.principal_atomic !== '1000000000' || q.fee_atomic !== '100000' ||
      open.offer?.principal_atomic !== q.principal_atomic || open.offer.collateral_sats !== q.collateral_sats ||
      !ledgerAmount(q.debt_atomic) || !ledgerAmount(q.collateral_sats) || q.collateral_sats === '0') return false;
  const principal=BigInt(q.principal_atomic), debt=BigInt(q.debt_atomic), total=debt+BigInt(q.fee_atomic);
  if (debt < principal || !ledgerAmount(String(total))) return false;
  const expected=[['Principal',principal],['Interest',debt-principal],['You repay',debt],['Network fee',q.fee_atomic],['Total debit',total]];
  return expected.every(([label,amount],i)=>{
    const [whole,fraction='']=potAmountText(amount).split('.');
    return view.rows[i]?.label === label && view.rows[i].value === '$'+BigInt(whole).toLocaleString('en-US')+'.'+fraction.padEnd(2,'0');
  }) && view.rows[2].detail === potAmountText(debt)+' USDm including interest' &&
    view.rows[4].detail === potAmountText(total)+' USDm from one note' &&
    view.rows[5]?.label === 'Bitcoin returned' && view.rows[5].detail === potAmountText(q.collateral_sats)+' BTC to '+address;
}

// Evaluated in the WebView. A status on a different loan cannot stand in.
export function borrowStatus(swapId) {
  const rows=[...document.querySelectorAll('#borrowPositions .borrow-pos')].filter(r=>r.dataset.swap===swapId);
  const status=rows.length===1 && rows[0].querySelector('.borrow-repay-status');
  if (!status || !status.getClientRects().length || getComputedStyle(status).visibility!=='visible') return null;
  const message=status.innerText.trim();
  return /^Repayment (submitted|unconfirmed)/.test(message) ? message : null;
}

// Relay evidence only. The peer and the Bitcoin wallet decide settlement.
export function borrowSubmitted(records, position, address, status) {
  const request=records[0]?.request, r=records[0]?.reply, q=position?.repayment;
  const fields=['principal_atomic','debt_atomic','fee_atomic','collateral_sats'];
  if (records.length !== 1 || !accepted(r) || r.relayed !== true || !position?.swap_id || !address ||
      request?.swapId !== position.swap_id || r.swap_id !== position.swap_id ||
      request.payoutTo !== address || r.payout_to !== address || q?.fee_atomic !== '100000' ||
      !fields.every(k=>ledgerAmount(q[k]) && request.reviewed?.[k] === q[k] && r.repayment?.[k] === q[k]) ||
      !ledgerAmount(r.input_atomic) || !ledgerAmount(r.change_atomic)) return false;
  const total=BigInt(q.debt_atomic)+BigInt(q.fee_atomic);
  return BigInt(r.input_atomic) === total+BigInt(r.change_atomic) &&
    (status === 'Repayment submitted. '+potAmountText(total)+' USDm including fee · '+potAmountText(r.change_atomic)+
      ' USDm change. Finality and Bitcoin return unconfirmed.' ||
     status === 'Repayment submitted. Finality and Bitcoin return unconfirmed.');
}

// Fresh BTC → SAT journey. A positive holding (even an equal mining
// reward) cannot stand in for the exact note this purchase produced.
export function bitcoinSatDelivery(commands, coins, history, opening, current, balance, shown) {
  if (!mintedOrders(commands, 'BTC', ['SAT'], '0.003', coins, history)) return false;
  const {request:q,reply:r} = commands[0], fill = balance?.final_sat_purchase;
  const row = history.find(s=>s.swap_id===r.swap_id);
  if (!row || !accepted(r) || !accepted(balance) || !accepted(fill) || !digest(r.txid) ||
      ![q.sendSats,q.feeSats,q.changeSats].every(units) || !q.feeSats ||
      q.sendSats !== row.deposit_atomic || r.sent_sats !== q.sendSats || r.fee_sats !== q.feeSats ||
      balance.balance_verified !== true || balance.verdict !== 'verified' ||
      fill.swap_id !== row.swap_id || fill.source !== 'BTC' || fill.paid_atomic !== String(row.coin_atomic) ||
      !ledgerAmount(fill.sat_atomic) || fill.sat_atomic === '0' || fill.sat_atomic !== balance.spendable_sat_atomic ||
      fill.fee_due_atomic !== String(BigInt(fill.sat_atomic) * 25n / 10000n) ||
      typeof shown !== 'string' || !shown.trim().endsWith(' and ' + satLabel(fill.sat_atomic) + '.')) return false;
  const before = nativeSpendable('BTC',opening), after = nativeSpendable('BTC',current);
  return before !== null && after !== null && opening.atomic_unit === '100000000' && current.atomic_unit === opening.atomic_unit &&
    opening.arriving_sats === 0 && current.arriving_sats === 0 && BigInt(q.changeSats) <= after &&
    (opening.coins !== 1 || BigInt(q.changeSats) === after) &&
    before - after === BigInt(q.sendSats) + BigInt(q.feeSats);
}

// Read the dialog only if both actions are reachable and the complete
// breakdown can be read, including on a short landscape screen.
export function potConfirmation(d) {
  const buttons=[...d.querySelectorAll('[data-confirm]')], content=d.querySelector('.confirm-payment') || d;
  if (document.querySelectorAll('[role="dialog"]').length!==1 || buttons.length!==2 ||
      content.querySelectorAll('.confirm-row').length!==4 || content.clientHeight<=0 ||
      content.scrollWidth>content.clientWidth+1 || (content.scrollHeight>content.clientHeight+1 &&
      !['auto','scroll'].includes(getComputedStyle(content).overflowY))) return '';
  for (const [i,button] of buttons.entries()) {
    const b=button.getBoundingClientRect();
    if (button.disabled || button.dataset.confirm!==['no','yes'][i] || button.innerText.trim()!==['Cancel','Buy SAT'][i] ||
        b.width<=0 || b.height<=0 || b.left<0 || b.top<0 || b.bottom>innerHeight || b.right>innerWidth ||
        !button.contains(document.elementFromPoint(b.left+b.width/2,b.top+b.height/2))) return '';
  }
  return d.innerText;
}

// Bind both the review and the later receipt to the same integer pricing rule.
// The current market offer can already have changed when the payment finishes.
function potFillPrice(row) {
  if (!['spend_atomic','fee_atomic','sat_atomic','input_atomic','change_atomic'].every(k => ledgerAmount(row?.[k])) ||
      row.sat_atomic === '0' || row.fee_atomic !== '100000' || typeof row.floor !== 'string' ||
      !/^[1-9]\d{0,38}$/.test(row.floor)) return null;
  const price = BigInt(row.floor), spend = BigInt(row.spend_atomic);
  if (price >= 1n << 128n || BigInt(row.sat_atomic) !== spend * 1000000n / price ||
      BigInt(row.input_atomic) !== spend + 100000n + BigInt(row.change_atomic)) return null;
  return (price / 1000000n).toLocaleString('en-US') + '.' +
    String(price % 1000000n).padStart(6, '0').replace(/0+$/, '').padEnd(2, '0');
}

// Independently read each displayed payment line and reconstruct the floor division.
// A successful comparison proves a review or a relay, never settlement.
export function potReview(records, amount, text, submitted, status, offer) {
  if (records.length !== (submitted ? 2 : 1) || !/^\d{1,20}(?:\.\d{1,8})?$/.test(amount)) return false;
  const [whole, frac = ''] = String(amount).split('.');
  const spend = BigInt(whole + frac.padEnd(8, '0'));
  const quote = records[0], q = quote?.reply, floor = potFillPrice(q);
  if (quote?.cmd !== 'wallet_repayment_pot' || quote.request?.spendAtomic !== String(spend) ||
      !confirmedRead(q) || q.scale !== 1000000 || !ledgerAmount(q.pot_sat_atomic) ||
      q.spend_atomic !== String(spend) || !floor) return false;
  const decimal = potAmountText;
  const sat = decimal(q.sat_atomic);
  const [stock, remainder] = decimal(q.pot_sat_atomic).split('.');
  const available = BigInt(stock).toLocaleString('en-US') + (remainder ? '.' + remainder : '');
  if (BigInt(q.sat_atomic) > BigInt(q.pot_sat_atomic) ||
      offer !== 'Pot: ' + available + ' SAT at $' + floor + ' each · $0.001 network fee') return false;
  const terms = [
    'Buy SAT from the repayment pot?',
    'You pay $' + decimal(spend),
    decimal(spend) + ' USDm, retired from the supply',
    'Floor per SAT $' + floor,
    'You receive ' + sat + ' SAT at the floor price, rounded down to whole atomic units',
    'Network fee $0.001',
    'Total $' + decimal(spend + 100000n),
    'From a ' + decimal(q.input_atomic) + ' USDm note · ' + decimal(q.change_atomic) + ' USDm change',
    '⚠ A confirmed purchase permanently retires the USDm you pay. A relay alone does not confirm your purchase.'
  ];
  if (typeof text !== 'string' || text.trim().replace(/\s+/g, ' ')!==terms.join(' ')+' Cancel Buy SAT') return false;
  if (!submitted) return true;
  const {cmd,request,reply} = records[1];
  const pending = 'Sent to custody · ' + sat + ' SAT · confirmation pending.';
  const received = 'Received ' + sat + ' SAT · payment and change verified · final.';
  return (status === pending || status === received) && confirmedRead(reply) && digest(reply.sat_cm) &&
    ledgerAmount(reply.change_atomic) &&
    (reply.change_atomic === '0' ? reply.change_cm === null :
      digest(reply.change_cm) && reply.change_cm.toLowerCase() !== reply.sat_cm.toLowerCase()) &&
    ledgerAmount(String(spend + BigInt(q.fee_atomic) + BigInt(reply.change_atomic))) &&
    cmd === 'wallet_pot_buy' && request?.spendAtomic === q.spend_atomic &&
    request.inputAtomic === q.input_atomic && request.changeAtomic === q.change_atomic &&
    request.satAtomic === q.sat_atomic && request.feeAtomic === q.fee_atomic && request.floor === q.floor &&
    reply?.relayed === true && ['spend_atomic','sat_atomic','fee_atomic','floor','input_atomic','change_atomic'].every(k => reply[k] === q[k]);
}

// This buyer submits one order. Check the terms while it is pending and
// again when its own final change and SAT have been found.
export function potTermsShown(receipt,terms) {
  const floor = potFillPrice(receipt);
  if (!floor) return false;
  const total = BigInt(receipt.input_atomic) - BigInt(receipt.change_atomic);
  return terms === 'Purchase 1 · ' + potAmountText(receipt.spend_atomic) + ' USDm + $' +
    potAmountText(receipt.fee_atomic) + ' fee · Change ' + potAmountText(receipt.change_atomic) +
    ' USDm · Total $' + potAmountText(total) + ' · Floor $' + floor + ' per SAT';
}

// The simulated buyer starts with one funding note and no SAT. Require
// that note's exact remainder and a final balance tied to both outputs.
export function potSettlement(b, receipt, opening, display, status, terms, observe) {
  if (!confirmedRead(receipt) || !confirmedRead(b) || !['spend_atomic','fee_atomic','change_atomic','sat_atomic'].every(k => ledgerAmount(receipt[k])) ||
      !Number.isSafeInteger(opening) || receipt.input_atomic !== String(opening) || !digest(receipt.sat_cm) || receipt.relayed !== true ||
      receipt.fee_atomic !== '100000' || receipt.spend_atomic === '0' || receipt.sat_atomic === '0' ||
      (receipt.change_atomic === '0' ? receipt.change_cm !== null :
        !digest(receipt.change_cm) || receipt.change_cm.toLowerCase() === receipt.sat_cm.toLowerCase())) return false;
  const change = BigInt(receipt.change_atomic), sat = BigInt(receipt.sat_atomic);
  if (!units(b.atomic) || !potTermsShown(receipt,terms)) return false;
  const spend = BigInt(receipt.spend_atomic), paid = BigInt(opening) - BigInt(b.atomic);
  const debit = BigInt(b.atomic) === change && paid === spend + BigInt(receipt.fee_atomic);
  const fees = paid - spend === 100000n;
  const final = finalCash(b, Number(change)) && b.pot_outputs_final === true;
  const tags = Object.keys(b.asset_units || {}).filter(k => b.asset_units[k] === 'SAT');
  const decimal = potAmountText(sat);
  const credit = display === sat && b.spendable_sat_atomic === receipt.sat_atomic &&
    tags.length === 1 && /^[0-9a-f]{48}$/.test(tags[0]) && units(b.assets_atomic?.[tags[0]]) &&
    BigInt(b.assets_atomic[tags[0]]) === sat && b.max_send_atomic?.[tags[0]] === b.assets_atomic[tags[0]] &&
    status === 'Received ' + decimal + ' SAT · payment and change verified · final.';
  if (!debit || !fees || !credit || !final) return false;
  observe?.({debit,fees,credit,final});
  return true;
}
