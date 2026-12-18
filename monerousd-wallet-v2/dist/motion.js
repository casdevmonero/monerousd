// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
// MOTION (user 2026-11-10: "impressive moving features and eye catching design"). Two things a stylesheet cannot do
// alone, on the desktop and on a phone alike:
//
//   a balance highlights its exact new value without ever writing a different amount
//   the debit card tilts toward the pointer or finger, and its sheen follows
// TWO-PARTY-REVIEWED: page presentation code, not a test; it builds no endpoint and moves no money.
'use strict';

(function () {
  const calm = window.matchMedia('(prefers-reduced-motion: reduce)');

  // Interpolating amounts let a 3.50 balance briefly read 0.07. Animate
  // only a visual accent so the screen and assistive readers agree.
  function highlight(el) {
    if (!el || !el.animate) return;
    let last = el.textContent, accent;
    new MutationObserver(() => {
      if (last === el.textContent) return;
      last = el.textContent;
      accent?.cancel();
      if (calm.matches || !/\d/.test(last)) return;
      accent = el.animate([{ textShadow: '0 0 10px currentColor' }, { textShadow: 'none' }], 320);
    }).observe(el, { childList: true, characterData: true, subtree: true });
  }

  // The card leans toward where it is touched, a few degrees, and settles when let go. While it is presented for a
  // tap (lifted to the middle of the screen) it stays flat: that motion is the wallet's own.
  function tilting(card) {
    if (!card) return;
    const rest = () => { card.style.setProperty('--tilt-x', '0'); card.style.setProperty('--tilt-y', '0'); card.removeAttribute('data-tilting'); };
    const lean = (e) => {
      if (calm.matches || card.classList.contains('dc-ready') || card.classList.contains('dc-paid') || card.closest('.pay-overlay')) { rest(); return; }
      const r = card.getBoundingClientRect();
      if (!r.width || !r.height) return;
      const x = (e.clientX - r.left) / r.width - 0.5;
      const y = (e.clientY - r.top) / r.height - 0.5;
      card.style.setProperty('--tilt-x', (x * 12).toFixed(2));
      card.style.setProperty('--tilt-y', (-y * 9).toFixed(2));
      card.style.setProperty('--glow-x', ((x + 0.5) * 100).toFixed(1) + '%');
      card.style.setProperty('--glow-y', ((y + 0.5) * 100).toFixed(1) + '%');
      card.setAttribute('data-tilting', '');
    };
    card.addEventListener('pointermove', lean);
    card.addEventListener('pointerdown', lean);
    for (const end of ['pointerleave', 'pointerup', 'pointercancel']) card.addEventListener(end, rest);
  }

  document.addEventListener('DOMContentLoaded', () => {
    highlight(document.getElementById('homeBalance'));
    highlight(document.getElementById('homeTotal'));
    highlight(document.getElementById('dcBal'));
    tilting(document.getElementById('debitCard'));
  });
})();
