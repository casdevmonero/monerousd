// Works in page.waitForFunction. A source-chain receipt is one step. The caller
// still has to observe the destination holding independently before counting a swap.
export function nativeSwapStatus([id, target, requiredPrefix = '']) {
  const el = document.getElementById(id);
  if (el?.classList.contains('err')) return 'error';
  if (!el?.classList.contains('ok')) return false;
  const text = el.textContent || '';
  if (!text.startsWith(requiredPrefix)) return false;
  const single = text.startsWith('✓ Swap to ' + target + ' sent on ') && text.endsWith('Settlement pending.');
  const pieces = /^✓ [1-9]\d* pieces? sent · /.test(text) && text.endsWith('Settlement pending for ' + target + '.');
  return (single || pieces) && 'sent';
}
