'use strict';

document.getElementById('export').addEventListener('click', () => {
  let gifts;
  try { gifts = JSON.parse(localStorage.getItem('giftarino.gifts') || '[]'); }
  catch { document.getElementById('result').textContent = 'The saved gift list could not be read.'; return; }
  if (!Array.isArray(gifts) || !gifts.length) {
    document.getElementById('result').textContent = 'No old Giftarino ideas were found in this browser.';
    return;
  }
  const file = new Blob([JSON.stringify({ format: 'giftarino', version: 1, gifts }, null, 2)], { type: 'application/json' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(file);
  link.download = `giftarino-local-${new Date().toISOString().slice(0, 10)}.json`;
  link.click();
  URL.revokeObjectURL(link.href);
  document.getElementById('result').textContent = `Downloaded ${gifts.length} gift${gifts.length === 1 ? '' : 's'}. The original browser copy was left in place.`;
});
