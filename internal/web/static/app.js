/**
 * @fileoverview Progressive client-side enhancements for OpenVPN Admin console:
 * user filtering, diff line highlighting, and destructive action confirmation.
 */

'use strict';

document.addEventListener('DOMContentLoaded', () => {
  // Highlight unified diff output lines (+ / -) when present.
  const diffPre = document.querySelector('[data-diff-viewer]');
  if (diffPre) {
    const rawLines = (diffPre.textContent || '').split('\n');
    diffPre.textContent = '';
    for (const line of rawLines) {
      const span = document.createElement('span');
      if (line.startsWith('+ ')) {
        span.className = 'diff-add';
      } else if (line.startsWith('- ')) {
        span.className = 'diff-del';
      }
      span.textContent = `${line}\n`;
      diffPre.appendChild(span);
    }
  }

  // Client-side instant filter for the users list.
  const searchInput = document.querySelector('[data-user-filter]');
  if (searchInput) {
    const cards = Array.from(document.querySelectorAll('[data-user-card]'));
    searchInput.addEventListener('input', () => {
      const keyword = searchInput.value.trim().toLowerCase();
      for (const card of cards) {
        const hay = (card.getAttribute('data-user-search') || '').toLowerCase();
        card.style.display = !keyword || hay.includes(keyword) ? '' : 'none';
      }
    });
  }

  // Confirmation prompt on forms marked with data-confirm.
  const confirmForms = document.querySelectorAll('form[data-confirm]');
  for (const form of confirmForms) {
    form.addEventListener('submit', (event) => {
      const message = form.getAttribute('data-confirm');
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  }
});
