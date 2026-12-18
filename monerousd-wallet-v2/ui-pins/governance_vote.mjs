import { confirmationView, finalCash } from './settlement.mjs';

// Return an explicit refusal immediately. Waiting for the positive text
// after a refusal used to consume the entire five-minute window.
export async function publicationShown(page, button, selector, pattern, timeout) {
  const status = await page.waitForFunction(([b, s, p]) => {
    const label = document.querySelector(s);
    if (label?.classList.contains('err')) return document.querySelector(b)?.disabled ? null : 'refused';
    return new RegExp(p).test(label?.textContent || '') ? 'published' : null;
  }, [button,selector,pattern], {timeout}).catch(() => null);
  if (!status) return false;
  try { return (await status.jsonValue()) === 'published'; }
  finally { await status.dispose(); }
}

const clean = r => !!r && !Object.hasOwn(r,'error') && (!Object.hasOwn(r,'ok') || r.ok === true) &&
  (!Object.hasOwn(r,'queued') || r.queued === false);
const zeroFee = r => clean(r) && (!Object.hasOwn(r,'fee_atomic') || [0,'0'].includes(r.fee_atomic));

// A controlled wallet without concurrent transfers. Require a fully
// settled cash snapshot and compare both assets around each action.
function unchangedAssets(a,b) {
  const sat=a?.spendable_sat_atomic;
  return clean(a) && clean(b) && finalCash(a,a.atomic) && finalCash(b,a.atomic) &&
    typeof sat==='string' && /^(0|[1-9]\d{0,19})$/.test(sat) && BigInt(sat)<=0xffffffffffffffffn &&
    b.spendable_sat_atomic===sat;
}

// Read the actual proposal and status together, using the page's locale.
async function displayed(page,id,value,record,weight=null) {
  return page.evaluate(({id,value,record,weight})=>{
    const text=e=>e?.getClientRects().length && !e.hidden && getComputedStyle(e).visibility==='visible'
      ? e.innerText.trim() : '';
    const buttons=[...document.querySelectorAll('#govRows .gov-vote')].filter(e=>e.dataset.pid===id);
    if(buttons.length!==1 || text(buttons[0])!=='Vote')return false;
    const card=buttons[0].closest('.gp');
    if(text(card?.querySelector('.gp-name'))!=='DAG width' || text(card?.querySelector('.gp-to'))!=='→ '+value)return false;
    const bars=[...card.querySelectorAll('.gp-bar')].filter(e=>text(e.querySelector('.gp-k'))==='Validators');
    const total=record.validator_total,tally=record.validator_tally;
    const expected=Number.isSafeInteger(total)&&total>0
      ? Math.round(tally*100/total)+'% · '+tally.toLocaleString()+' of '+total.toLocaleString()
      : tally.toLocaleString();
    const status=weight===null ? 'Proposal listed by this node · '+id
      : 'Vote recorded by this node · weight '+weight.toLocaleString()+' · '+id;
    return bars.length===1 && text(bars[0].querySelector('.gp-v'))===expected &&
      text(document.querySelector('#propStatus.ok'))===status;
  },{id,value,record,weight});
}

// Inspect the same node reads the wallet made. This cannot attest peer agreement or enactment.
export async function proposalAndVote(page, records, value, step, readBalance, compare, beforeVote) {
  const card = page.locator('#govProposeCard');
  if (!await card.evaluate(d => d.open)) await card.locator('summary').click();
  await page.selectOption('#propKind','dag_width');
  await page.fill('#propValue',value);
  const timeout = 3000, since = records.length;
  const writes = () => records.slice(since).filter(r => r.cmd !== 'wallet_governance');
  async function approve(button, id) {
    const dialog = page.locator('.confirm-dialog');
    await button.click({timeout});
    const text = await dialog.innerText({timeout}).catch(() => '');
    const detail = 'DAG width → ' + value + (id ? ' · Proposal ' + id : '');
    const view = text ? await dialog.evaluate(confirmationView).catch(()=>null) : null;
    const line = view?.rows?.[0];
    const right = !!view?.unique && view.rows.length===1 && line.label==='Network fee' && line.value==='$0.00' &&
      writes().length === (id ? 1 : 0) && line.detail===detail &&
      view.title===(id ? 'Sign validator vote' : 'Create proposal');
    step(id ? 'Confirm the exact vote' : 'Create proposal opens one confirmation', right);
    if (text) await dialog.locator('[data-confirm="'+(right?'yes':'no')+'"]').click({timeout});
    if (!right) return false;
    return page.locator('#propStatus.ok, #propStatus.err').waitFor({state:'visible',timeout})
      .then(() => page.locator('#propStatus.ok').isVisible(), () => false);
  }
  function row(record, id) {
    const snapshot = record?.reply;
    if (record?.cmd !== 'wallet_governance' || !clean(snapshot) || snapshot.status !== 'OK' || !Array.isArray(snapshot.proposals)) return;
    const found = snapshot.proposals.filter(p => p?.id === id), p = found[0];
    if (found.length === 1 && clean(p) && (!Object.hasOwn(p,'status') || p.status==='OK') &&
        p.kind === 'dag_width' && p.value === Number(value) && p.miner_tally === 0 &&
        Number.isSafeInteger(p.validator_tally) && p.validator_tally >= 0)
      return {validator_tally:p.validator_tally,validator_total:snapshot.validator_total,miner_tally:p.miner_tally};
  }
  const balance=async()=>{try {return await readBalance();} catch {return null;}};
  const opening = await balance();
  const listed = await approve(page.locator('#btnPropose'));
  const [proposal] = writes(), id = proposal?.reply?.proposal_id;
  const listedRow=row(records[records.indexOf(proposal)+1],id);
  const middle = listed && await balance();
  const created = listed && writes().length === 1 && proposal?.cmd === 'wallet_propose' &&
    proposal.request?.kind === 'dag_width' && proposal.request.value === value && proposal.reply?.status === 'OK' &&
    zeroFee(proposal.reply) && typeof id === 'string' && /^[0-9a-f]{64}$/.test(id) &&
    listedRow?.validator_tally === 0 && await displayed(page,id,value,listedRow);
  step('the proposal is created', created);
  const unchanged = created && unchangedAssets(opening,middle);
  step('outcome wallet_propose debit',unchanged,'No USDm or SAT debited in the controlled wallet');
  step('outcome wallet_propose fees',unchanged,'Controlled wallet before and after the proposal');
  if (!unchanged) return false;
  // In NetSim the peer must see the proposal independently before the
  // browser even opens a vote. A later tally cannot establish this order.
  if (beforeVote) {
    const ready = await beforeVote({id,kind:proposal.request.kind,value:Number(value),
      validators:listedRow.validator_tally,miners:listedRow.miner_tally}) === true;
    step('the peer observed the exact proposal before voting',ready);
    if (!ready) return false;
  }
  const button = page.locator('#govRows .gov-vote[data-pid="'+id+'"]');
  const offered = await button.count() === 1 && await button.isVisible();
  step('the new proposal offers a vote', offered);
  if (!offered) return false;
  const start = records.length;
  const shown = await approve(button,id);
  const [,vote] = writes(), index = records.indexOf(vote);
  const before = index > start && row(records[index-1],id), after = row(records[index+1],id);
  const r = vote?.reply;
  const end = shown && await balance();
  const counted = !!(shown && writes().length === 2 && vote?.cmd === 'wallet_gov_vote' && vote.request?.proposalId === id &&
    vote.request.kind === proposal.request.kind && vote.request.value === proposal.request.value &&
    zeroFee(r) && (!Object.hasOwn(r,'proposal_id') || r.proposal_id===id) &&
    r?.status === 'OK' && r.recorded === true && Number.isSafeInteger(r.weight) && r.weight > 0 &&
    before && after && before.validator_tally === listedRow.validator_tally &&
    after.validator_tally - before.validator_tally === r.weight &&
    await displayed(page,id,value,after,r.weight));
  step('the vote is signed and counted', counted);
  const voted = counted && unchangedAssets(middle,end);
  step('the zero-fee vote leaves spendable USDm and SAT unchanged', voted);
  step('outcome wallet_gov_vote readback', voted, 'Attached node only');
  // Only the public proposal and chamber counts leave this helper.
  // The other node must supply its own opening and closing snapshots.
  if (voted) compare({id,kind:proposal.request.kind,value:Number(proposal.request.value),
    opening:before.validator_tally,weight:r.weight,observed:after.validator_tally,miners:after.miner_tally});
  return voted;
}
