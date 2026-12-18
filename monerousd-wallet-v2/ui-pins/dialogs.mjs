// Runs inside the isolated browser. Never forward the review text to a node.
export function installDialogObserver() {
  let last = null, first = null;
  const clear = () => { first = last = null; };
  window.addEventListener('keydown', e => { if (e.key === 'Escape') clear(); }, true);
  window.addEventListener('click', (ev) => {
    const d = ev.target.closest?.('[role="dialog"]');
    if (d && ev.target.closest('[data-more]')) return;
    const button = ev.target.closest?.('[data-confirm="yes"]');
    if (!d || !button || button.disabled) return clear();
    const warning = d.querySelector('#confirmCostWarning');
    const title = d.querySelector('#confirmCostTitle')?.innerText || '';
    const review = {text:d.innerText, warning:warning?.innerText || ''};
    // Both Earn reviews precede both submissions. The first alone never
    // authorizes either leg. Reject a mismatched pool or reversed order.
    const start = /^First, deposit SAT into the (\S+) pool$/.exec(title);
    if (start) {
      clear();
      if (button.innerText === 'Deposit SAT') first = {coin:start[1], review};
      return;
    }
    if (title.startsWith('Then, deposit ')) {
      const prior = first;
      clear();
      if (prior && title.endsWith(' into the ' + prior.coin + ' pool') &&
          button.innerText === 'Deposit ' + prior.coin) {
        last = {coin:prior.coin, sat:prior.review, review};
      }
      return;
    }
    clear();
    last = {review};
  }, true);
  window.__uiPinTakeReview = (cmd, args) => {
    const pending = last;
    clear();
    if (!pending) return null;
    if (!pending.coin) return pending.review;
    if (pending.coin !== args?.coin) return null;
    if (pending.sat) {
      if (cmd !== 'wallet_earn_deposit') return null;
      last = {coin:pending.coin, review:pending.review};
      return pending.sat;
    }
    return cmd === 'wallet_coin_earn' || cmd === 'wallet_earn_deposit_coin' ? pending.review : null;
  };
}
