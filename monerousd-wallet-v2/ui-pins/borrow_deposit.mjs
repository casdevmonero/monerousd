// The live Borrow journey funds only the instruction a person can read and copy.
// Runs inside the page. Read one render so an amount and an address cannot come from different responses.
export function borrowDeposit() {
  const card = document.querySelector('#borrowDeposit .dep-block');
  const address = card?.querySelector('pre.addr-box');
  const amount = card?.querySelector('.field-label');
  const copy = card?.querySelector('[data-dep-copy]');
  if (![address, amount, copy].every(el => el?.getClientRects().length && getComputedStyle(el).visibility === 'visible')) return null;
  const btc_address = address.innerText.trim();
  const match = /^Send (0|[1-9]\d*)\.(\d{8}) BTC to$/.exec(amount.textContent.trim());
  if (!match || !/^\S{40,}$/.test(btc_address) || btc_address !== copy.dataset.depCopy) return null;
  const sats = Number(match[1] + match[2]);
  const btc = sats / 1e8;
  return sats > 0 && Number.isSafeInteger(sats) && Math.round(btc * 1e8) === sats ? { btc_address, btc } : null;
}
