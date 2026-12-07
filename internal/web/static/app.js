/**
 * @license
 * Copyright 2026 OpenVPN Admin Authors
 * SPDX-License-Identifier: MIT
 */

/**
 * @fileoverview Client-side UI controller for navigation, dialogs, form
 * validation, live session telemetry, configuration diff preview, and table
 * filtering/pagination.
 */

'use strict';

(() => {
  const STORAGE_USER_VIEW = 'ovpn_admin_user_view';
  const STORAGE_SIDEBAR_COLLAPSED = 'ovpn_admin_sidebar_collapsed';
  const SESSION_NAV_Y = 'ovpn_admin_nav_y';

  const INLINE_SVGS = {
    copy: '<svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    check: '<svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>',
    eye: '<svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>',
    eyeOff: '<svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>',
    key: '<svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>',
    alert: '<svg class="ui-icon ui-icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
    checkSm: '<svg class="ui-icon ui-icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>',
  };

  const copyTimers = new WeakMap();

  function safeStorageGet(store, key) {
    try {
      return store.getItem(key);
    } catch {
      return null;
    }
  }

  function safeStorageSet(store, key, val) {
    try {
      store.setItem(key, val);
    } catch {
      // Ignore storage quota or privacy-mode exceptions.
    }
  }

  function formatBytesHuman(bytes) {
    const val = Number(bytes) || 0;
    if (val < 1024) return `${Math.round(val)} B`;
    const units = ['KiB', 'MiB', 'GiB', 'TiB'];
    let u = -1;
    let n = val;
    do {
      n /= 1024;
      u += 1;
    } while (n >= 1024 && u < units.length - 1);
    return `${n.toFixed(1)} ${units[u]}`;
  }

  function formatRateHuman(bytesPerSec) {
    return `${formatBytesHuman(bytesPerSec)}/s`;
  }

  /**
   * Displays a transient toast notification (capped at 2 concurrent items).
   * @param {string} message Notification text to display.
   * @param {string=} kind Visual severity ('info' or 'error').
   */
  function showToast(message, kind = 'info') {
    const stack = document.querySelector('[data-toast-stack]');
    if (!stack || !message) return;

    while (stack.children.length >= 2) {
      stack.firstElementChild.remove();
    }

    const isError = kind === 'error';
    const toast = document.createElement('div');
    toast.className = `toast${isError ? ' is-error' : ''}`;
    toast.setAttribute('role', isError ? 'alert' : 'status');

    const ico = document.createElement('span');
    ico.className = 'toast-ico';
    ico.innerHTML = isError ? INLINE_SVGS.alert : INLINE_SVGS.checkSm;

    const span = document.createElement('span');
    span.textContent = message;

    toast.appendChild(ico);
    toast.appendChild(span);
    stack.appendChild(toast);

    window.setTimeout(() => {
      toast.classList.add('is-leaving');
      window.setTimeout(() => toast.remove(), 180);
    }, 2600);
  }

  /**
   * Writes text to the system clipboard.
   * @param {string} text Text to copy.
   * @return {!Promise<boolean>} Whether the copy operation succeeded.
   */
  async function writeClipboardRaw(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const area = document.createElement('textarea');
        area.value = text;
        area.style.position = 'fixed';
        area.style.opacity = '0';
        document.body.appendChild(area);
        area.select();
        document.execCommand('copy');
        area.remove();
      }
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Copies text and briefly swaps a check icon onto the trigger button.
   * @param {!Element} btn Trigger button element.
   * @param {string} text Text to copy.
   * @param {string=} restoreSvg Optional SVG markup to restore after timeout.
   */
  async function triggerInlineCopy(btn, text, restoreSvg = INLINE_SVGS.copy) {
    const ok = await writeClipboardRaw(text);
    if (!ok) {
      showToast('复制失败，请手动复制', 'error');
      return;
    }

    window.clearTimeout(copyTimers.get(btn));
    const origLabel = btn.dataset.origLabel || btn.getAttribute('aria-label') || btn.getAttribute('title') || '复制';
    btn.dataset.origLabel = origLabel;

    const slot = btn.querySelector('[data-copy-icon]') || btn;
    btn.classList.add('is-copied');
    btn.setAttribute('aria-label', '已复制');
    btn.setAttribute('title', '已复制');
    slot.innerHTML = INLINE_SVGS.check;

    const timer = window.setTimeout(() => {
      btn.classList.remove('is-copied');
      btn.setAttribute('aria-label', origLabel);
      btn.setAttribute('title', origLabel);
      slot.innerHTML = restoreSvg;
    }, 1500);
    copyTimers.set(btn, timer);
  }

  /**
   * Sets or clears an inline validation error message below an input element.
   * @param {?Element} inputEl Target form control.
   * @param {string} message Error text, or empty string to clear.
   */
  function setFieldError(inputEl, message) {
    if (!inputEl) return;
    const wrap = inputEl.closest('.field') || inputEl.closest('.setting-control');
    if (!wrap) return;
    const errEl = wrap.querySelector('.field-error');
    if (message) {
      wrap.classList.add('is-invalid');
      inputEl.setAttribute('aria-invalid', 'true');
      if (errEl) {
        errEl.textContent = message;
        errEl.classList.add('is-visible');
      }
    } else {
      wrap.classList.remove('is-invalid');
      inputEl.removeAttribute('aria-invalid');
      if (errEl) {
        errEl.textContent = '';
        errEl.classList.remove('is-visible');
      }
    }
  }

  /**
   * Opens a modal overlay and invokes an optional focus callback.
   * @param {?Element} modalEl Modal root element.
   * @param {function()=} onOpened Optional callback run on the next frame.
   */
  function openModalAnimated(modalEl, onOpened) {
    if (!modalEl) return;
    modalEl.hidden = false;
    modalEl.setAttribute('aria-hidden', 'false');
    modalEl.getBoundingClientRect();
    modalEl.classList.add('is-open');
    if (onOpened) window.setTimeout(onOpened, 25);
  }

  /**
   * Closes a modal overlay and optionally restores focus.
   * @param {?Element} modalEl Modal root element.
   * @param {?Element=} returnFocusEl Element to receive focus on close.
   */
  function closeModalAnimated(modalEl, returnFocusEl) {
    if (!modalEl || modalEl.hidden) return;
    modalEl.classList.remove('is-open');
    modalEl.setAttribute('aria-hidden', 'true');
    window.setTimeout(() => {
      modalEl.hidden = true;
      if (returnFocusEl && typeof returnFocusEl.focus === 'function') {
        returnFocusEl.focus();
      }
    }, 170);
  }

  /**
   * Updates sliding thumb and underline offsets for segmented and tab bars.
   * @param {(!Document|!Element)=} root Root node to scan.
   */
  function syncSlidingControls(root = document) {
    for (const seg of root.querySelectorAll('.segmented')) {
      const active = seg.querySelector('.seg-btn.is-active');
      if (!active) continue;
      let thumb = seg.querySelector('.seg-thumb');
      if (!thumb) {
        thumb = document.createElement('span');
        thumb.className = 'seg-thumb';
        thumb.setAttribute('aria-hidden', 'true');
        seg.prepend(thumb);
      }
      seg.classList.add('is-hydrated');
      thumb.style.transform = `translateX(${active.offsetLeft}px)`;
      thumb.style.width = `${active.offsetWidth}px`;
    }

    for (const bar of root.querySelectorAll('.tabs-bar')) {
      const active = bar.querySelector('.tab-btn.is-active');
      if (!active) continue;
      let line = bar.querySelector('.tab-underline');
      if (!line) {
        line = document.createElement('span');
        line.className = 'tab-underline';
        line.setAttribute('aria-hidden', 'true');
        bar.appendChild(line);
      }
      line.style.transform = `translateX(${active.offsetLeft}px)`;
      line.style.width = `${active.offsetWidth}px`;
    }
  }

  /**
   * Renders table pagination controls.
   * @param {!Element} mountEl Container element.
   * @param {number} total Total filtered item count.
   * @param {number} page Current 1-based page index.
   * @param {number} pageSize Items per page.
   * @param {function(number, number)} onChange Callback receiving (page, size).
   */
  function renderPager(mountEl, total, page, pageSize, onChange) {
    if (!mountEl) return;
    if (total <= 0) {
      mountEl.innerHTML = '';
      return;
    }

    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const cur = Math.min(Math.max(1, page), totalPages);
    const start = (cur - 1) * pageSize + 1;
    const end = Math.min(total, cur * pageSize);

    const pages = [];
    for (let i = 1; i <= totalPages; i += 1) {
      if (i === 1 || i === totalPages || Math.abs(i - cur) <= 1) {
        pages.push(i);
      } else if (pages[pages.length - 1] !== '…') {
        pages.push('…');
      }
    }

    mountEl.innerHTML = `
      <div class="table-footer" aria-label="表格分页">
        <div class="pager-left">
          <span class="mono">共 ${total} 条 · 第 ${start}–${end} 条</span>
          <select class="pager-size" data-pager-size aria-label="每页显示条数">
            ${[10, 20, 50].map((n) => `<option value="${n}"${pageSize === n ? ' selected' : ''}>${n} 条/页</option>`).join('')}
          </select>
        </div>
        <nav class="pager-nav" aria-label="页码导航">
          <button type="button" class="pager-btn" data-pager-page="${cur - 1}"${cur <= 1 ? ' disabled' : ''}>上一页</button>
          ${pages.map((p) => p === '…'
            ? '<span style="padding:0 4px;color:var(--text-subtle);">…</span>'
            : `<button type="button" class="pager-btn${p === cur ? ' is-active' : ''}" data-pager-page="${p}"${p === cur ? ' aria-current="page"' : ''}>${p}</button>`
          ).join('')}
          <button type="button" class="pager-btn" data-pager-page="${cur + 1}"${cur >= totalPages ? ' disabled' : ''}>下一页</button>
        </nav>
      </div>
    `;

    const sizeSel = mountEl.querySelector('[data-pager-size]');
    if (sizeSel) {
      sizeSel.addEventListener('change', () => onChange(1, Number(sizeSel.value) || 10));
    }
    for (const btn of mountEl.querySelectorAll('[data-pager-page]')) {
      btn.addEventListener('click', () => {
        const next = Number(btn.getAttribute('data-pager-page'));
        if (Number.isFinite(next) && next >= 1 && next <= totalPages) {
          onChange(next, pageSize);
        }
      });
    }
  }

  /**
   * Initializes navigation progress bar, flash dismissals, refresh spinners,
   * and duplicate-submission locks.
   */
  function initProgressAndForms() {
    const bar = document.querySelector('[data-top-progress]');

    document.addEventListener('click', (event) => {
      const refreshBtn = event.target.closest('[data-refresh-btn]');
      if (refreshBtn) {
        refreshBtn.classList.add('is-spinning');
      }

      const link = event.target.closest('a[href]');
      if (!link || link.target === '_blank' || event.metaKey || event.ctrlKey) return;
      const href = link.getAttribute('href') || '';
      if (href.startsWith('/') && !href.includes('/download') && !href.startsWith('#')) {
        if (bar) bar.classList.add('is-loading');
      }
    });

    for (const btn of document.querySelectorAll('[data-dismiss-flash]')) {
      btn.addEventListener('click', () => {
        const flash = btn.closest('.flash');
        if (flash) flash.remove();
      });
    }

    for (const form of document.querySelectorAll('form[data-submit-feedback]')) {
      form.addEventListener('submit', (event) => {
        if (event.defaultPrevented) return;
        if (form.dataset.submitting === 'true') {
          event.preventDefault();
          return;
        }
        const submitter = event.submitter || form.querySelector('button[type="submit"]');
        if (submitter && !submitter.hasAttribute('data-ajax-preview')) {
          form.dataset.submitting = 'true';
          submitter.classList.add('is-busy');
          if (bar) bar.classList.add('is-loading');
        }
      });
    }

    // Validate login fields inline.
    const loginForm = document.querySelector('[data-login-form]');
    if (loginForm) {
      const userEl = loginForm.querySelector('#username');
      const passEl = loginForm.querySelector('#password');
      if (userEl) userEl.addEventListener('input', () => setFieldError(userEl, ''));
      if (passEl) passEl.addEventListener('input', () => setFieldError(passEl, ''));
      loginForm.addEventListener('submit', (event) => {
        let ok = true;
        if (userEl && !userEl.value.trim()) {
          setFieldError(userEl, '请输入登录账号');
          ok = false;
        }
        if (passEl && !passEl.value) {
          setFieldError(passEl, '请输入登录密码');
          ok = false;
        }
        if (!ok) event.preventDefault();
      });
    }
  }

  /**
   * Initializes desktop sidebar collapse, cross-page sliding active indicator,
   * and responsive mobile drawer.
   */
  function initShellNavigation() {
    const shell = document.querySelector('[data-app-shell]');
    const collapseBtn = document.querySelector('[data-collapse-sidebar]');
    const indicator = document.querySelector('[data-nav-indicator]');
    const nav = document.querySelector('[data-main-nav]');

    const positionNavIndicator = (animateFromStored = false) => {
      if (!indicator || !nav) return;
      const active = nav.querySelector('.nav-link.is-active');
      if (!active) return;
      const targetY = active.offsetTop;
      const prevRaw = safeStorageGet(window.sessionStorage, SESSION_NAV_Y);

      if (animateFromStored && prevRaw !== null) {
        const prevY = Number(prevRaw);
        if (Number.isFinite(prevY) && prevY !== targetY) {
          indicator.style.transition = 'none';
          indicator.style.transform = `translateY(${prevY}px)`;
          indicator.style.opacity = '1';
          indicator.getBoundingClientRect();
          indicator.style.transition = '';
        }
      }
      indicator.style.transform = `translateY(${targetY}px)`;
      indicator.style.opacity = '1';
      safeStorageSet(window.sessionStorage, SESSION_NAV_Y, String(targetY));
    };

    if (shell) {
      if (safeStorageGet(window.localStorage, STORAGE_SIDEBAR_COLLAPSED) === '1') {
        shell.classList.add('is-collapsed');
      }
      if (collapseBtn) {
        collapseBtn.addEventListener('click', () => {
          const collapsed = shell.classList.toggle('is-collapsed');
          safeStorageSet(window.localStorage, STORAGE_SIDEBAR_COLLAPSED, collapsed ? '1' : '0');
          window.setTimeout(() => {
            positionNavIndicator(false);
            syncSlidingControls();
          }, 250);
        });
      }
    }

    if (nav) {
      for (const link of nav.querySelectorAll('.nav-link')) {
        link.addEventListener('click', () => {
          const cur = nav.querySelector('.nav-link.is-active');
          if (cur) safeStorageSet(window.sessionStorage, SESSION_NAV_Y, String(cur.offsetTop));
        });
      }
      window.requestAnimationFrame(() => positionNavIndicator(true));
    }

    // Toggle mobile navigation drawer.
    const sidebar = document.querySelector('[data-sidebar]');
    const backdrop = document.querySelector('[data-sidebar-backdrop]');
    const toggleBtn = document.querySelector('[data-toggle-sidebar]');
    if (sidebar && backdrop && toggleBtn) {
      const closeDrawer = () => {
        sidebar.classList.remove('is-open');
        backdrop.classList.remove('is-open');
        toggleBtn.setAttribute('aria-expanded', 'false');
      };
      toggleBtn.addEventListener('click', () => {
        const open = sidebar.classList.toggle('is-open');
        backdrop.classList.toggle('is-open', open);
        toggleBtn.setAttribute('aria-expanded', String(open));
      });
      backdrop.addEventListener('click', closeDrawer);
      document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && sidebar.classList.contains('is-open')) {
          closeDrawer();
        }
      });
    }
  }

  /**
   * Initializes the Ctrl+K / Cmd+K quick command palette.
   */
  function initCommandPalette() {
    const modal = document.querySelector('[data-cmd-modal]');
    const input = document.querySelector('[data-cmd-input]');
    const list = document.querySelector('[data-cmd-list]');
    if (!modal || !input || !list) return;

    const closeBtn = modal.querySelector('[data-close-cmd]');
    const items = Array.from(list.querySelectorAll('.cmd-item'));
    let activeIdx = 0;
    let triggerEl = null;

    const visibleItems = () => items.filter((el) => !el.hidden);

    const syncHighlight = () => {
      const vis = visibleItems();
      if (activeIdx >= vis.length) activeIdx = 0;
      if (activeIdx < 0) activeIdx = Math.max(0, vis.length - 1);
      for (const el of items) {
        el.classList.remove('is-selected');
        el.setAttribute('aria-selected', 'false');
      }
      if (vis[activeIdx]) {
        vis[activeIdx].classList.add('is-selected');
        vis[activeIdx].setAttribute('aria-selected', 'true');
      }
    };

    const openPalette = () => {
      triggerEl = document.activeElement;
      input.value = '';
      for (const el of items) el.hidden = false;
      activeIdx = 0;
      syncHighlight();
      openModalAnimated(modal, () => input.focus());
    };

    const closePalette = () => closeModalAnimated(modal, triggerEl);

    for (const trigger of document.querySelectorAll('[data-open-cmd]')) {
      trigger.addEventListener('click', openPalette);
    }
    if (closeBtn) closeBtn.addEventListener('click', closePalette);

    modal.addEventListener('click', (event) => {
      if (event.target === modal) closePalette();
    });

    input.addEventListener('input', () => {
      const q = input.value.trim().toLowerCase();
      for (const item of items) {
        const hay = `${item.textContent} ${item.getAttribute('data-cmd-keywords') || ''}`.toLowerCase();
        item.hidden = Boolean(q && !hay.includes(q));
      }
      activeIdx = 0;
      syncHighlight();
    });

    for (const item of items) {
      item.addEventListener('click', () => {
        const href = item.getAttribute('data-cmd-href');
        if (href) window.location.href = href;
      });
    }

    document.addEventListener('keydown', (event) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        if (!modal.hidden) closePalette();
        else openPalette();
        return;
      }
      if (modal.hidden) return;

      if (event.key === 'Escape') {
        event.preventDefault();
        closePalette();
      } else if (event.key === 'ArrowDown') {
        event.preventDefault();
        activeIdx += 1;
        syncHighlight();
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        activeIdx -= 1;
        syncHighlight();
      } else if (event.key === 'Enter') {
        const vis = visibleItems();
        if (vis[activeIdx]) {
          event.preventDefault();
          const href = vis[activeIdx].getAttribute('data-cmd-href');
          if (href) window.location.href = href;
        }
      }
    });
  }

  /**
   * Initializes the confirmation dialog (focusing Cancel by default).
   * @return {function(string, function(), string=)} Imperative prompt helper.
   */
  function initConfirmModal() {
    const modal = document.querySelector('[data-confirm-modal]');
    const msgEl = document.querySelector('[data-confirm-message]');
    const cancelBtn = document.querySelector('[data-confirm-cancel]');
    const closeBtn = document.querySelector('[data-confirm-close]');
    const acceptBtn = document.querySelector('[data-confirm-accept]');

    let onAccept = null;
    let triggerEl = null;

    const closeConfirm = () => {
      onAccept = null;
      closeModalAnimated(modal, triggerEl);
    };

    const askConfirm = (message, callback, acceptLabel = '确认') => {
      if (!modal || !msgEl || !cancelBtn || !acceptBtn) {
        if (window.confirm(message)) callback();
        return;
      }
      triggerEl = document.activeElement;
      msgEl.textContent = message;
      acceptBtn.textContent = acceptLabel;
      onAccept = callback;
      openModalAnimated(modal, () => cancelBtn.focus());
    };

    if (modal && cancelBtn && acceptBtn) {
      cancelBtn.addEventListener('click', closeConfirm);
      if (closeBtn) closeBtn.addEventListener('click', closeConfirm);
      modal.addEventListener('click', (event) => {
        if (event.target === modal) closeConfirm();
      });
      acceptBtn.addEventListener('click', () => {
        const fn = onAccept;
        closeConfirm();
        if (fn) fn();
      });
      document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && !modal.hidden) {
          event.preventDefault();
          closeConfirm();
        }
      });
    }

    for (const form of document.querySelectorAll('form[data-confirm]')) {
      form.addEventListener('submit', (event) => {
        if (form.dataset.confirmed === 'true') {
          delete form.dataset.confirmed;
          return;
        }
        event.preventDefault();
        const message = form.getAttribute('data-confirm') || '确认执行此操作？';
        askConfirm(message, () => {
          form.dataset.confirmed = 'true';
          if (typeof form.requestSubmit === 'function') {
            form.requestSubmit();
          } else {
            form.submit();
          }
        });
      });
    }

    return askConfirm;
  }

  /**
   * Scores password strength on a 0..4 heuristic scale.
   * @param {string} val Candidate password.
   * @return {{score: number, label: string}} Numeric score and localized label.
   */
  function evaluatePasswordStrength(val) {
    if (!val) return {score: 0, label: '未输入'};
    if (val.length < 6) return {score: 1, label: '至少 6 位'};

    let classes = 0;
    if (/[a-z]/.test(val)) classes += 1;
    if (/[A-Z]/.test(val)) classes += 1;
    if (/[0-9]/.test(val)) classes += 1;
    if (/[^a-zA-Z0-9]/.test(val)) classes += 1;

    if (val.length >= 14 && classes >= 3) return {score: 4, label: '很强'};
    if (val.length >= 10 && classes >= 3) return {score: 3, label: '较强'};
    if (val.length >= 8 && classes >= 2) return {score: 2, label: '中等'};
    return {score: 1, label: '较弱'};
  }

  /**
   * Generates a 16-character password using window.crypto.getRandomValues.
   * @return {string} Generated password string.
   */
  function generateStrongPassword() {
    const alphabet = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*-_';
    const bytes = new Uint32Array(16);
    window.crypto.getRandomValues(bytes);
    let out = '';
    for (let i = 0; i < bytes.length; i += 1) {
      out += alphabet[bytes[i] % alphabet.length];
    }
    return out;
  }

  /**
   * Initializes inline copy triggers, password eye/eye-off toggles, CSPRNG
   * generators, and 4-bar strength meters.
   */
  function initPasswordAndCopyTools() {
    document.addEventListener('click', (event) => {
      const copyBtn = event.target.closest('[data-copy]');
      if (copyBtn) {
        triggerInlineCopy(copyBtn, copyBtn.getAttribute('data-copy') || '');
        return;
      }

      const toggleBtn = event.target.closest('[data-toggle-password]');
      if (toggleBtn) {
        const targetId = toggleBtn.getAttribute('data-toggle-password') || '';
        const input = document.getElementById(targetId);
        if (input) {
          const reveal = input.type === 'password';
          input.type = reveal ? 'text' : 'password';
          toggleBtn.innerHTML = reveal ? INLINE_SVGS.eyeOff : INLINE_SVGS.eye;
          const label = reveal ? '隐藏密码' : '显示密码';
          toggleBtn.setAttribute('title', label);
          toggleBtn.setAttribute('aria-label', label);
        }
        return;
      }

      const genBtn = event.target.closest('[data-gen-password]');
      if (genBtn) {
        const targetId = genBtn.getAttribute('data-gen-password') || '';
        const input = document.getElementById(targetId);
        if (input) {
          const generated = generateStrongPassword();
          input.value = generated;
          input.type = 'text';
          setFieldError(input, '');
          const eyeBtn = document.querySelector(`[data-toggle-password="${targetId}"]`);
          if (eyeBtn) {
            eyeBtn.innerHTML = INLINE_SVGS.eyeOff;
            eyeBtn.setAttribute('title', '隐藏密码');
            eyeBtn.setAttribute('aria-label', '隐藏密码');
          }
          input.dispatchEvent(new Event('input', {bubbles: true}));
          triggerInlineCopy(genBtn, generated, INLINE_SVGS.key);
        }
      }
    });

    for (const input of document.querySelectorAll('[data-strength-target]')) {
      const meter = document.getElementById(input.getAttribute('data-strength-target') || '');
      if (!meter) continue;
      const labelEl = meter.querySelector('[data-strength-label]');
      input.addEventListener('input', () => {
        setFieldError(input, '');
        const {score, label} = evaluatePasswordStrength(input.value);
        meter.setAttribute('data-score', String(score));
        if (labelEl) labelEl.textContent = label;
      });
    }
  }

  /**
   * Builds a cubic Bezier SVG path string from {x, y} coordinates.
   * @param {!Array<{x: number, y: number}>} pts Ordered coordinate list.
   * @return {string} SVG path data string.
   */
  function buildSmoothSvgPath(pts) {
    if (!pts.length) return '';
    let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
    for (let i = 0; i < pts.length - 1; i += 1) {
      const p0 = pts[i];
      const p1 = pts[i + 1];
      const cx = ((p0.x + p1.x) / 2).toFixed(1);
      d += ` C ${cx} ${p0.y.toFixed(1)}, ${cx} ${p1.y.toFixed(1)}, ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
    }
    return d;
  }

  /**
   * Initializes real-time SVG tunnel telemetry chart on /dashboard by sampling
   * /api/v1/openvpn/sessions and computing live TX/RX throughput deltas.
   */
  function initDashboardTelemetry() {
    const panel = document.querySelector('[data-telemetry-panel]');
    const stage = panel ? panel.querySelector('[data-telemetry-stage]') : null;
    if (!panel || !stage) return;

    const txReadout = panel.querySelector('[data-telemetry-tx-readout]');
    const rxReadout = panel.querySelector('[data-telemetry-rx-readout]');
    const modeBtns = Array.from(panel.querySelectorAll('[data-telemetry-mode]'));

    const initRx = Number(panel.getAttribute('data-init-rx') || '0');
    const initTx = Number(panel.getAttribute('data-init-tx') || '0');

    let mode = 'rate';
    let prevTotalRx = initRx;
    let prevTotalTx = initTx;
    let prevTs = Date.now();

    const nowLabel = () => new Date().toTimeString().slice(0, 8);
    const samples = Array.from({length: 10}, (_, idx) => ({
      label: idx === 9 ? nowLabel() : '—',
      rateTx: 0,
      rateRx: 0,
      totalTx: initTx,
      totalRx: initRx,
    }));

    const drawChart = () => {
      const W = 760;
      const H = 148;
      const padL = 52;
      const padR = 10;
      const padT = 10;
      const padB = 24;
      const plotW = W - padL - padR;
      const plotH = H - padT - padB;
      const baseY = padT + plotH;

      const txArr = samples.map((s) => (mode === 'rate' ? s.rateTx : s.totalTx));
      const rxArr = samples.map((s) => (mode === 'rate' ? s.rateRx : s.totalRx));
      const rawMax = Math.max(...txArr, ...rxArr, 1024);
      const maxVal = rawMax * 1.15;

      const toPts = (arr) => arr.map((v, i) => ({
        x: padL + (i / (arr.length - 1)) * plotW,
        y: padT + plotH - (v / maxVal) * plotH,
        v,
      }));

      const txPts = toPts(txArr);
      const rxPts = toPts(rxArr);
      const txLine = buildSmoothSvgPath(txPts);
      const rxLine = buildSmoothSvgPath(rxPts);
      const txArea = `${txLine} L ${txPts[txPts.length - 1].x.toFixed(1)} ${baseY} L ${txPts[0].x.toFixed(1)} ${baseY} Z`;
      const rxArea = `${rxLine} L ${rxPts[rxPts.length - 1].x.toFixed(1)} ${baseY} L ${rxPts[0].x.toFixed(1)} ${baseY} Z`;

      const fmtTick = mode === 'rate' ? formatRateHuman : formatBytesHuman;
      const grid = [0, 0.5, 1].map((t) => {
        const y = (padT + plotH * (1 - t)).toFixed(1);
        const label = t === 0 ? '0' : fmtTick(maxVal * t);
        return `
          <line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#e2e8f0" stroke-dasharray="${t === 0 ? 'none' : '3 3'}"/>
          <text x="${padL - 7}" y="${Number(y) + 3.5}" text-anchor="end" font-size="10" fill="#94a3b8" font-family="var(--font-mono)">${label}</text>
        `;
      }).join('');

      const xLabels = [0, 3, 6, 9].map((idx) => {
        const x = padL + (idx / 9) * plotW;
        const anchor = idx === 9 ? 'end' : idx === 0 ? 'start' : 'middle';
        return `<text x="${x.toFixed(1)}" y="${H - 5}" text-anchor="${anchor}" font-size="10" fill="#94a3b8" font-family="var(--font-mono)">${samples[idx].label}</text>`;
      }).join('');

      stage.innerHTML = `
        <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
          <defs>
            <linearGradient id="gradTxLive" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="#2563eb" stop-opacity="0.22"/>
              <stop offset="100%" stop-color="#2563eb" stop-opacity="0.01"/>
            </linearGradient>
            <linearGradient id="gradRxLive" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="#10b981" stop-opacity="0.18"/>
              <stop offset="100%" stop-color="#10b981" stop-opacity="0.01"/>
            </linearGradient>
          </defs>
          ${grid}
          <path d="${txArea}" fill="url(#gradTxLive)"/>
          <path d="${rxArea}" fill="url(#gradRxLive)"/>
          <path d="${txLine}" fill="none" stroke="#2563eb" stroke-width="2" stroke-linecap="round"/>
          <path d="${rxLine}" fill="none" stroke="#10b981" stroke-width="2" stroke-linecap="round"/>
          <line data-hover-line x1="0" y1="${padT}" x2="0" y2="${baseY}" stroke="#94a3b8" stroke-dasharray="2 2" opacity="0"/>
          <circle data-dot-tx cx="0" cy="0" r="4" fill="#2563eb" stroke="#ffffff" stroke-width="2" opacity="0"/>
          <circle data-dot-rx cx="0" cy="0" r="4" fill="#10b981" stroke="#ffffff" stroke-width="2" opacity="0"/>
          ${xLabels}
        </svg>
        <div class="chart-tooltip" data-chart-tip></div>
      `;

      const hoverLine = stage.querySelector('[data-hover-line]');
      const dotTx = stage.querySelector('[data-dot-tx]');
      const dotRx = stage.querySelector('[data-dot-rx]');
      const tip = stage.querySelector('[data-chart-tip]');

      stage.onmousemove = (event) => {
        const rect = stage.getBoundingClientRect();
        const relX = ((event.clientX - rect.left) / rect.width) * W;
        const ratio = Math.max(0, Math.min(1, (relX - padL) / plotW));
        const idx = Math.round(ratio * 9);
        const ptTx = txPts[idx];
        const ptRx = rxPts[idx];

        hoverLine.setAttribute('x1', String(ptTx.x));
        hoverLine.setAttribute('x2', String(ptTx.x));
        hoverLine.setAttribute('opacity', '1');
        dotTx.setAttribute('cx', String(ptTx.x));
        dotTx.setAttribute('cy', String(ptTx.y));
        dotTx.setAttribute('opacity', '1');
        dotRx.setAttribute('cx', String(ptRx.x));
        dotRx.setAttribute('cy', String(ptRx.y));
        dotRx.setAttribute('opacity', '1');

        tip.innerHTML = `<div style="color:#94a3b8;margin-bottom:2px;">${samples[idx].label}</div><div><span style="color:#60a5fa;">↑ TX</span> ${fmtTick(ptTx.v)} · <span style="color:#34d399;">↓ RX</span> ${fmtTick(ptRx.v)}</div>`;
        const pxX = (ptTx.x / W) * rect.width;
        tip.style.left = `${Math.min(Math.max(8, pxX - 80), Math.max(8, rect.width - 210))}px`;
        tip.classList.add('is-visible');
      };

      stage.onmouseleave = () => {
        hoverLine.setAttribute('opacity', '0');
        dotTx.setAttribute('opacity', '0');
        dotRx.setAttribute('opacity', '0');
        tip.classList.remove('is-visible');
      };

      const latest = samples[samples.length - 1];
      if (txReadout) {
        txReadout.textContent = mode === 'rate' ? formatRateHuman(latest.rateTx) : formatBytesHuman(latest.totalTx);
      }
      if (rxReadout) {
        rxReadout.textContent = mode === 'rate' ? formatRateHuman(latest.rateRx) : formatBytesHuman(latest.totalRx);
      }
    };

    for (const btn of modeBtns) {
      btn.addEventListener('click', () => {
        mode = btn.getAttribute('data-telemetry-mode') || 'rate';
        for (const b of modeBtns) {
          const active = b === btn;
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-selected', String(active));
        }
        syncSlidingControls(panel);
        drawChart();
      });
    }

    const pollSessions = async () => {
      if (document.visibilityState !== 'visible') return;
      try {
        const resp = await window.fetch('/api/v1/openvpn/sessions', {headers: {Accept: 'application/json'}});
        if (!resp.ok) return;
        const data = await resp.json();
        const list = Array.isArray(data.sessions) ? data.sessions : [];
        let sumRx = 0;
        let sumTx = 0;
        for (const s of list) {
          sumRx += Number(s.bytesIn) || 0;
          sumTx += Number(s.bytesOut) || 0;
        }
        const now = Date.now();
        const elapsedSec = Math.max(1, (now - prevTs) / 1000);
        const rateRx = sumRx >= prevTotalRx ? (sumRx - prevTotalRx) / elapsedSec : 0;
        const rateTx = sumTx >= prevTotalTx ? (sumTx - prevTotalTx) / elapsedSec : 0;
        prevTotalRx = sumRx;
        prevTotalTx = sumTx;
        prevTs = now;

        samples.shift();
        samples.push({
          label: nowLabel(),
          rateTx,
          rateRx,
          totalTx: sumTx,
          totalRx: sumRx,
        });
        drawChart();
      } catch {
        // Keep displaying existing sample buffer on transient network errors.
      }
    };

    drawChart();
    window.setInterval(pollSessions, 5000);
  }

  /**
   * Renders line-level LCS diff text into numbered DOM rows.
   * @param {!Element} viewerEl Diff output container.
   * @param {string} rawDiff Line-level diff text prefixed with '  ', '+ ', '- '.
   * @param {?Element} statsEl Summary badge element.
   * @param {?Element=} tabStatsEl Optional secondary tab badge element.
   */
  function renderStructuredDiff(viewerEl, rawDiff, statsEl, tabStatsEl) {
    viewerEl.textContent = '';
    const lines = String(rawDiff || '').replace(/\r\n/g, '\n').split('\n');
    let added = 0;
    let removed = 0;
    let lineNo = 0;

    const frag = document.createDocumentFragment();
    for (const line of lines) {
      if (!line && lines.length === 1) continue;
      lineNo += 1;
      const row = document.createElement('div');
      row.className = 'diff-line';
      if (line.startsWith('+ ')) {
        row.classList.add('is-add');
        added += 1;
      } else if (line.startsWith('- ')) {
        row.classList.add('is-del');
        removed += 1;
      }

      const ln = document.createElement('span');
      ln.className = 'diff-ln';
      ln.textContent = String(lineNo);

      const code = document.createElement('span');
      code.textContent = line;

      row.appendChild(ln);
      row.appendChild(code);
      frag.appendChild(row);
    }
    viewerEl.appendChild(frag);

    if (statsEl) {
      statsEl.innerHTML = `<span class="diff-stat-add">+${added}</span><span class="diff-stat-del">-${removed}</span>`;
    }
    if (tabStatsEl) {
      tabStatsEl.textContent = added || removed ? `+${added} -${removed}` : '';
    }
  }

  /**
   * Initializes /config form dirty tracking, validation, and AJAX diff preview.
   * @param {function(string, function(), string=)} askConfirm Confirmation helper.
   */
  function initConfigStudio(askConfirm) {
    const form = document.querySelector('[data-config-form]');
    if (!form) return;

    const dirtyBar = document.querySelector('[data-dirty-bar]');
    const dirtyCountLabel = document.querySelector('[data-dirty-count-label]');
    const statusPill = document.querySelector('[data-config-status-pill]');
    const diffContainer = document.querySelector('[data-diff-container]');
    const tabStatsEl = document.querySelector('[data-diff-tab-stats]');
    const redirectLabel = form.querySelector('[data-redirect-label]');
    const advSummary = form.querySelector('[data-adv-summary]');
    const tabBtns = Array.from(document.querySelectorAll('[data-cfg-tab]'));
    const formPane = document.querySelector('[data-cfg-pane="form"]');
    const diffPane = document.querySelector('[data-cfg-pane="diff"]');
    const discardBtn = document.querySelector('[data-discard-config]');
    const previewBtn = document.querySelector('[data-ajax-preview]');
    const applyBtn = document.querySelector('[data-apply-config]');

    const trackedNames = [
      'bindAddress', 'port', 'protocol', 'network', 'dnsServers', 'pushRoutes',
      'redirectGateway', 'tlsMode', 'cipher', 'auth', 'keepalive', 'ccdPath',
      'logPath', 'rawExtra',
    ];

    const snapshotValues = () => {
      const snap = {};
      for (const name of trackedNames) {
        const el = form.elements.namedItem(name);
        if (!el) continue;
        snap[name] = el.type === 'checkbox' ? String(el.checked) : String(el.value);
      }
      return snap;
    };

    const initialValues = snapshotValues();
    let latestRawDiff = '';

    const existingViewer = document.querySelector('[data-diff-viewer]');
    if (existingViewer) {
      latestRawDiff = existingViewer.textContent || '';
      renderStructuredDiff(existingViewer, latestRawDiff, document.querySelector('[data-diff-stats]'), tabStatsEl);
    }

    const bindDiffCopy = () => {
      const copyBtn = document.querySelector('[data-copy-diff]');
      if (copyBtn) {
        copyBtn.onclick = () => triggerInlineCopy(copyBtn, latestRawDiff);
      }
    };
    bindDiffCopy();

    const syncDirtyState = () => {
      const cur = snapshotValues();
      let changed = 0;
      for (const k of trackedNames) {
        if (cur[k] !== initialValues[k]) changed += 1;
      }
      if (dirtyBar) dirtyBar.classList.toggle('is-visible', changed > 0);
      if (dirtyCountLabel) dirtyCountLabel.textContent = `已修改 ${changed} 项参数`;
      if (redirectLabel && form.elements.redirectGateway) {
        redirectLabel.textContent = form.elements.redirectGateway.checked ? '已开启（全局出口）' : '已关闭（仅内网分流）';
      }
      if (advSummary) {
        const tls = form.elements.tlsMode ? form.elements.tlsMode.value : '';
        const cip = form.elements.cipher ? (form.elements.cipher.value.split(':')[0] || '') : '';
        const auth = form.elements.auth ? form.elements.auth.value : '';
        const ka = form.elements.keepalive ? form.elements.keepalive.value : '';
        advSummary.textContent = `${tls} · ${cip} · ${auth} · ${ka}`;
      }
    };

    const validateConfig = () => {
      let ok = true;
      const bindEl = form.elements.bindAddress;
      const portEl = form.elements.port;
      const netEl = form.elements.network;
      const kaEl = form.elements.keepalive;
      const rawEl = form.elements.rawExtra;
      const advDetails = form.querySelector('[data-cfg-adv]');

      const port = Number(portEl ? portEl.value : 0);
      if (!bindEl.value.trim() || !Number.isInteger(port) || port < 1 || port > 65535) {
        setFieldError(bindEl, '监听地址不能为空且端口需在 1–65535 之间');
        ok = false;
      } else {
        setFieldError(bindEl, '');
      }

      if (netEl && !/^\d{1,3}(\.\d{1,3}){3}\s+\d{1,3}(\.\d{1,3}){3}$/.test(netEl.value.trim())) {
        setFieldError(netEl, '请按「子网 掩码」格式填写，如 10.8.0.0 255.255.255.0');
        ok = false;
      } else if (netEl) {
        setFieldError(netEl, '');
      }

      if (kaEl && !/^\d+\s+\d+$/.test(kaEl.value.trim())) {
        if (advDetails) advDetails.open = true;
        setFieldError(kaEl, '格式需为两个正整数，如 10 120');
        ok = false;
      } else if (kaEl) {
        setFieldError(kaEl, '');
      }

      if (rawEl && /^\s*(up|down|client-connect|client-disconnect|learn-address|plugin|script-security)\b/mi.test(rawEl.value)) {
        if (advDetails) advDetails.open = true;
        setFieldError(rawEl, '检测到受限外部脚本钩子指令，已拦截');
        ok = false;
      } else if (rawEl) {
        setFieldError(rawEl, '');
      }

      return ok;
    };

    const fetchDiffPreview = async () => {
      if (!diffContainer) return;
      const fd = new FormData(form);
      const csrfToken = String(fd.get('csrfToken') || '');
      const payload = {
        bindAddress: String(fd.get('bindAddress') || ''),
        port: String(fd.get('port') || ''),
        protocol: String(fd.get('protocol') || ''),
        network: String(fd.get('network') || ''),
        dnsServers: String(fd.get('dnsServers') || ''),
        pushRoutes: String(fd.get('pushRoutes') || ''),
        redirectGateway: fd.get('redirectGateway') === 'true',
        dataCiphers: String(fd.get('cipher') || ''),
        auth: String(fd.get('auth') || ''),
        ccdPath: String(fd.get('ccdPath') || ''),
        logPath: String(fd.get('logPath') || ''),
        tlsMode: String(fd.get('tlsMode') || ''),
        keepalive: String(fd.get('keepalive') || ''),
        rawExtra: String(fd.get('rawExtra') || ''),
      };

      try {
        const resp = await window.fetch('/api/v1/openvpn/config/preview', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'X-CSRF-Token': csrfToken,
          },
          body: JSON.stringify(payload),
        });
        const ct = resp.headers.get('Content-Type') || '';
        if (!ct.includes('application/json')) {
          showToast('预览请求响应异常，请刷新重试', 'error');
          return;
        }
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          const errMsg = data.message || data.reason || '参数校验未通过';
          if (statusPill) {
            statusPill.className = 'status-badge-soft is-danger';
            statusPill.innerHTML = '<span class="status-inline is-danger">校验失败</span>';
          }
          showToast(errMsg, 'error');
          return;
        }

        latestRawDiff = (data.preview && data.preview.diff) || '';
        diffContainer.innerHTML = `
          <div class="diff-box">
            <div class="diff-toolbar">
              <div class="section-head-left">
                <span class="mono">server.conf</span>
                <div class="diff-stats" data-diff-stats></div>
              </div>
              <button class="icon-btn" type="button" data-copy-diff title="复制 Diff" aria-label="复制 Diff">
                <span data-copy-icon>${INLINE_SVGS.copy}</span>
              </button>
            </div>
            <div class="diff-lines" data-diff-viewer></div>
          </div>
        `;
        const viewer = diffContainer.querySelector('[data-diff-viewer]');
        const stats = diffContainer.querySelector('[data-diff-stats]');
        if (viewer) renderStructuredDiff(viewer, latestRawDiff, stats, tabStatsEl);
        bindDiffCopy();

        if (statusPill) {
          statusPill.className = 'status-badge-soft is-warn';
          statusPill.innerHTML = '<span class="status-inline is-warn">预览中（未保存）</span>';
        }
        syncSlidingControls();
      } catch {
        showToast('无法连接预览接口，请检查网络', 'error');
      }
    };

    const switchTab = (tab) => {
      const isDiff = tab === 'diff';
      if (formPane) formPane.hidden = isDiff;
      if (diffPane) diffPane.hidden = !isDiff;
      for (const b of tabBtns) {
        const active = b.getAttribute('data-cfg-tab') === tab;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-selected', String(active));
      }
      if (previewBtn) previewBtn.textContent = isDiff ? '返回表单' : '查看 Diff';
      syncSlidingControls();
      if (isDiff) fetchDiffPreview();
    };

    for (const btn of tabBtns) {
      btn.addEventListener('click', () => {
        const next = btn.getAttribute('data-cfg-tab') || 'form';
        if (next === 'diff' && !validateConfig()) return;
        switchTab(next);
      });
    }

    if (previewBtn) {
      previewBtn.addEventListener('click', () => {
        const inDiff = diffPane && !diffPane.hidden;
        if (!inDiff && !validateConfig()) return;
        switchTab(inDiff ? 'form' : 'diff');
      });
    }

    if (discardBtn) {
      discardBtn.addEventListener('click', () => {
        for (const name of trackedNames) {
          const el = form.elements.namedItem(name);
          if (!el) continue;
          if (el.type === 'checkbox') el.checked = initialValues[name] === 'true';
          else el.value = initialValues[name];
          setFieldError(el, '');
        }
        syncDirtyState();
        switchTab('form');
      });
    }

    form.addEventListener('input', syncDirtyState);
    form.addEventListener('change', syncDirtyState);

    form.addEventListener('submit', (event) => {
      if (!validateConfig()) {
        switchTab('form');
        event.preventDefault();
        return;
      }
      const sub = event.submitter;
      if (sub && sub === applyBtn && form.dataset.applyConfirmed !== 'true') {
        event.preventDefault();
        askConfirm('确认写入并应用新的 server.conf 配置？', () => {
          form.dataset.applyConfirmed = 'true';
          if (typeof form.requestSubmit === 'function') {
            form.requestSubmit(applyBtn);
          } else {
            form.action = '/config/apply';
            form.submit();
          }
        }, '确认应用');
      }
    });
  }

  /**
   * Initializes /users table/card view, search, segmented filter, pagination,
   * user create/edit modal, and password reset modal.
   */
  function initUsersDirectory() {
    const container = document.querySelector('[data-users-container]');
    if (!container) return;

    const searchInput = container.querySelector('[data-user-filter]');
    const clearBtn = container.querySelector('[data-clear-user-search]');
    const resetBtn = container.querySelector('[data-reset-user-filter]');
    const statusBtns = Array.from(container.querySelectorAll('[data-user-status-filter]'));
    const viewBtns = Array.from(container.querySelectorAll('[data-view-switch]'));
    const tableRows = Array.from(container.querySelectorAll('.user-view-table [data-user-item]'));
    const cardItems = Array.from(container.querySelectorAll('.user-card-list [data-user-item]'));
    const emptyEl = container.querySelector('[data-user-filter-empty]');
    const countEl = document.querySelector('[data-user-visible-count]');
    const pagerEl = container.querySelector('[data-user-pager]');

    let activeFilter = 'all';
    let page = 1;
    let pageSize = 10;

    const savedMode = safeStorageGet(window.localStorage, STORAGE_USER_VIEW);
    if (savedMode === 'table' || savedMode === 'cards') {
      container.setAttribute('data-view-mode', savedMode);
      for (const b of viewBtns) {
        const active = b.getAttribute('data-view-switch') === savedMode;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-pressed', String(active));
      }
    }

    for (const btn of viewBtns) {
      btn.addEventListener('click', () => {
        const mode = btn.getAttribute('data-view-switch') || 'table';
        container.setAttribute('data-view-mode', mode);
        safeStorageSet(window.localStorage, STORAGE_USER_VIEW, mode);
        for (const b of viewBtns) {
          const active = b === btn;
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-pressed', String(active));
        }
        syncSlidingControls(container);
      });
    }

    const applyFilterAndPaging = () => {
      const keyword = (searchInput ? searchInput.value : '').trim().toLowerCase();
      if (clearBtn) clearBtn.hidden = !keyword;

      const matchedIds = [];
      for (const row of tableRows) {
        const status = (row.getAttribute('data-user-status') || '').toLowerCase();
        const role = (row.getAttribute('data-user-role') || '').toLowerCase();
        const hay = (row.getAttribute('data-user-search') || '').toLowerCase();
        const statusOk = activeFilter === 'all' || (activeFilter === 'admin' ? role === 'admin' : status === activeFilter);
        const textOk = !keyword || hay.includes(keyword);
        if (statusOk && textOk) matchedIds.push(row.getAttribute('data-user-id'));
      }

      const total = matchedIds.length;
      const totalPages = Math.max(1, Math.ceil(total / pageSize));
      if (page > totalPages) page = totalPages;
      const pageSet = new Set(matchedIds.slice((page - 1) * pageSize, page * pageSize));

      for (const el of [...tableRows, ...cardItems]) {
        el.hidden = !pageSet.has(el.getAttribute('data-user-id'));
      }

      if (countEl) countEl.textContent = String(total);
      if (emptyEl) emptyEl.hidden = !(total === 0 && tableRows.length > 0);
      renderPager(pagerEl, total, page, pageSize, (nextPage, nextSize) => {
        page = nextPage;
        pageSize = nextSize;
        applyFilterAndPaging();
      });
    };

    for (const btn of statusBtns) {
      btn.addEventListener('click', () => {
        activeFilter = btn.getAttribute('data-user-status-filter') || 'all';
        page = 1;
        for (const b of statusBtns) {
          const active = b === btn;
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-selected', String(active));
        }
        syncSlidingControls(container);
        applyFilterAndPaging();
      });
    }

    if (searchInput) {
      searchInput.addEventListener('input', () => {
        page = 1;
        applyFilterAndPaging();
      });
    }
    if (clearBtn && searchInput) {
      clearBtn.addEventListener('click', () => {
        searchInput.value = '';
        page = 1;
        applyFilterAndPaging();
        searchInput.focus();
      });
    }
    if (resetBtn && searchInput) {
      resetBtn.addEventListener('click', () => {
        searchInput.value = '';
        activeFilter = 'all';
        page = 1;
        for (const b of statusBtns) {
          const active = b.getAttribute('data-user-status-filter') === 'all';
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-selected', String(active));
        }
        syncSlidingControls(container);
        applyFilterAndPaging();
      });
    }

    applyFilterAndPaging();

    // User create and edit modal.
    const userModal = document.querySelector('[data-user-modal]');
    const userForm = document.querySelector('[data-user-modal-form]');
    const pwField = document.querySelector('[data-user-pw-field]');
    const expField = document.querySelector('[data-user-exp-field]');
    const modalTitle = document.getElementById('userModalTitle');
    const modalSubmit = document.querySelector('[data-user-modal-submit]');
    let userTrigger = null;
    let isEditMode = Boolean(userModal && userModal.getAttribute('data-auto-open') === 'edit');

    const openUserEditor = (userData) => {
      if (!userModal || !userForm) return;
      userTrigger = document.activeElement;
      isEditMode = Boolean(userData);
      for (const inp of userForm.querySelectorAll('input, select')) setFieldError(inp, '');

      const uName = userForm.elements.username;
      const uDisplay = userForm.elements.displayName;
      const uRole = userForm.elements.role;
      const uStatus = userForm.elements.status;
      const uPw = userForm.elements.password;
      const uExp = userForm.elements.expiresAt;
      const uNote = userForm.elements.note;

      if (userData) {
        userForm.action = `/users/${userData.id}`;
        if (modalTitle) modalTitle.textContent = `编辑 @${userData.username}`;
        if (modalSubmit) modalSubmit.textContent = '保存修改';
        uName.value = userData.username;
        uName.readOnly = true;
        uDisplay.value = userData.display;
        uRole.value = userData.role || 'user';
        uStatus.value = userData.status || 'active';
        if (uPw) uPw.value = '';
        if (pwField) pwField.hidden = true;
        if (expField) expField.classList.add('is-full');
        uExp.value = userData.expires || '';
        uNote.value = userData.note || '';
      } else {
        userForm.action = '/users';
        if (modalTitle) modalTitle.textContent = '新建账号';
        if (modalSubmit) modalSubmit.textContent = '创建账号';
        uName.value = '';
        uName.readOnly = false;
        uDisplay.value = '';
        uRole.value = 'user';
        uStatus.value = 'active';
        if (uPw) {
          uPw.value = '';
          uPw.dispatchEvent(new Event('input', {bubbles: true}));
        }
        if (pwField) pwField.hidden = false;
        if (expField) expField.classList.remove('is-full');
        uExp.value = '';
        uNote.value = '';
      }

      openModalAnimated(userModal, () => (userData ? uDisplay : uName).focus());
    };

    const closeUserEditor = () => closeModalAnimated(userModal, userTrigger);

    for (const btn of document.querySelectorAll('[data-open-create-user]')) {
      btn.addEventListener('click', () => openUserEditor(null));
    }
    for (const btn of document.querySelectorAll('[data-edit-user]')) {
      btn.addEventListener('click', () => openUserEditor({
        id: btn.getAttribute('data-u-id') || '',
        username: btn.getAttribute('data-u-username') || '',
        display: btn.getAttribute('data-u-display') || '',
        role: btn.getAttribute('data-u-role') || 'user',
        status: btn.getAttribute('data-u-status') || 'active',
        expires: btn.getAttribute('data-u-expires') || '',
        note: btn.getAttribute('data-u-note') || '',
      }));
    }
    for (const btn of document.querySelectorAll('[data-close-user-modal]')) {
      btn.addEventListener('click', closeUserEditor);
    }
    if (userModal) {
      userModal.addEventListener('click', (event) => {
        if (event.target === userModal) closeUserEditor();
      });
      if (userModal.getAttribute('data-auto-open') === 'edit') {
        openModalAnimated(userModal);
      }
    }
    if (userForm) {
      const existingNames = new Set(
        tableRows.map((r) => (r.querySelector('strong') ? r.querySelector('strong').textContent.replace(/^@/, '').toLowerCase() : ''))
      );
      userForm.elements.username.addEventListener('input', () => setFieldError(userForm.elements.username, ''));
      userForm.addEventListener('submit', (event) => {
        if (isEditMode) return;
        let ok = true;
        const uname = userForm.elements.username.value.trim();
        if (!/^[a-zA-Z0-9._-]{2,32}$/.test(uname)) {
          setFieldError(userForm.elements.username, '需为 2–32 位字母、数字或 ._-');
          ok = false;
        } else if (existingNames.has(uname.toLowerCase())) {
          setFieldError(userForm.elements.username, '该用户名已存在');
          ok = false;
        }
        const pwEl = userForm.elements.password;
        if (pwEl && pwEl.value.length < 6) {
          setFieldError(pwEl, '初始密码至少 6 位');
          ok = false;
        }
        if (!ok) event.preventDefault();
      });
    }

    // Password reset modal.
    const resetModal = document.querySelector('[data-reset-pw-modal]');
    const resetForm = document.querySelector('[data-reset-pw-form]');
    const resetTitle = document.getElementById('resetPwTitle');
    const resetInput = document.getElementById('resetModalPassword');
    let resetTrigger = null;

    const closeResetModal = () => closeModalAnimated(resetModal, resetTrigger);

    for (const btn of document.querySelectorAll('[data-reset-user-pw]')) {
      btn.addEventListener('click', () => {
        if (!resetModal || !resetForm || !resetInput) return;
        resetTrigger = document.activeElement;
        const uid = btn.getAttribute('data-u-id') || '';
        const uname = btn.getAttribute('data-u-username') || '';
        resetForm.action = `/users/${uid}/reset-password`;
        if (resetTitle) resetTitle.textContent = `重置 @${uname} 密码`;
        resetInput.value = '';
        resetInput.type = 'password';
        resetInput.dispatchEvent(new Event('input', {bubbles: true}));
        setFieldError(resetInput, '');
        openModalAnimated(resetModal, () => resetInput.focus());
      });
    }
    for (const btn of document.querySelectorAll('[data-close-reset-pw]')) {
      btn.addEventListener('click', closeResetModal);
    }
    if (resetModal) {
      resetModal.addEventListener('click', (event) => {
        if (event.target === resetModal) closeResetModal();
      });
    }
    if (resetForm && resetInput) {
      resetForm.addEventListener('submit', (event) => {
        if (resetInput.value.length < 6) {
          event.preventDefault();
          setFieldError(resetInput, '新密码至少 6 位');
          resetInput.focus();
        }
      });
    }

    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape') return;
      if (resetModal && !resetModal.hidden) closeResetModal();
      else if (userModal && !userModal.hidden) closeUserEditor();
    });
  }

  /**
   * Initializes /audit category filter, search, KV/JSON detail drawer, and
   * client-side pagination.
   */
  function initAuditTimeline() {
    const rows = Array.from(document.querySelectorAll('[data-audit-row]'));
    if (rows.length === 0) return;

    const catBtns = Array.from(document.querySelectorAll('[data-audit-cat]'));
    const searchInput = document.querySelector('[data-audit-filter]');
    const clearBtn = document.querySelector('[data-clear-audit-search]');
    const resetBtn = document.querySelector('[data-reset-audit-filter]');
    const emptyEl = document.querySelector('[data-audit-filter-empty]');
    const countEl = document.querySelector('[data-audit-visible-count]');
    const pagerEl = document.querySelector('[data-audit-pager]');

    let activePrefixes = ['all'];
    let page = 1;
    let pageSize = 10;

    const openSet = new Set();

    const syncAuditRows = () => {
      const q = (searchInput ? searchInput.value : '').trim().toLowerCase();
      if (clearBtn) clearBtn.hidden = !q;

      const matched = [];
      for (const row of rows) {
        const action = (row.getAttribute('data-audit-action') || '').toLowerCase();
        const hay = (row.getAttribute('data-audit-search') || '').toLowerCase();
        const catOk = activePrefixes[0] === 'all' || activePrefixes.some((p) => action.startsWith(p));
        const qOk = !q || hay.includes(q);
        if (catOk && qOk) matched.push(row);
      }

      const total = matched.length;
      const totalPages = Math.max(1, Math.ceil(total / pageSize));
      if (page > totalPages) page = totalPages;
      const visibleSlice = new Set(matched.slice((page - 1) * pageSize, page * pageSize));

      for (const row of rows) {
        const id = row.getAttribute('data-audit-id') || '';
        const show = visibleSlice.has(row);
        row.hidden = !show;
        const detailRow = document.querySelector(`[data-audit-detail-for="${id}"]`);
        if (detailRow) {
          detailRow.hidden = !(show && openSet.has(id));
        }
      }

      if (countEl) countEl.textContent = String(total);
      if (emptyEl) emptyEl.hidden = total > 0;
      renderPager(pagerEl, total, page, pageSize, (nextPage, nextSize) => {
        page = nextPage;
        pageSize = nextSize;
        syncAuditRows();
      });
    };

    for (const btn of catBtns) {
      btn.addEventListener('click', () => {
        const raw = btn.getAttribute('data-audit-cat') || 'all';
        activePrefixes = raw.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
        page = 1;
        for (const b of catBtns) {
          const active = b === btn;
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-selected', String(active));
        }
        syncSlidingControls();
        syncAuditRows();
      });
    }

    if (searchInput) {
      searchInput.addEventListener('input', () => {
        page = 1;
        syncAuditRows();
      });
    }
    if (clearBtn && searchInput) {
      clearBtn.addEventListener('click', () => {
        searchInput.value = '';
        page = 1;
        syncAuditRows();
        searchInput.focus();
      });
    }
    if (resetBtn && searchInput) {
      resetBtn.addEventListener('click', () => {
        searchInput.value = '';
        activePrefixes = ['all'];
        page = 1;
        for (const b of catBtns) {
          const active = b.getAttribute('data-audit-cat') === 'all';
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-selected', String(active));
        }
        syncSlidingControls();
        syncAuditRows();
      });
    }

    // Populate KV/JSON detail drawers on demand.
    for (const btn of document.querySelectorAll('[data-toggle-details]')) {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-toggle-details') || '';
        const row = btn.closest('.audit-row');
        const detailRow = document.querySelector(`[data-audit-detail-for="${id}"]`);
        if (!row || !detailRow) return;

        const panel = detailRow.querySelector('.audit-detail-panel');
        const kvEl = detailRow.querySelector('[data-audit-kv-view]');
        const jsonEl = detailRow.querySelector('[data-audit-json-view]');

        if (panel && !panel.dataset.hydrated) {
          panel.dataset.hydrated = 'true';
          const raw = panel.getAttribute('data-raw-json') || '{}';
          try {
            const parsed = JSON.parse(raw);
            if (jsonEl) jsonEl.textContent = JSON.stringify(parsed, null, 2);
            if (kvEl && parsed && typeof parsed === 'object') {
              kvEl.textContent = '';
              for (const [k, v] of Object.entries(parsed)) {
                const item = document.createElement('div');
                const dt = document.createElement('dt');
                dt.textContent = k;
                const dd = document.createElement('dd');
                dd.textContent = typeof v === 'object' ? JSON.stringify(v) : String(v);
                item.appendChild(dt);
                item.appendChild(dd);
                kvEl.appendChild(item);
              }
            }
          } catch {
            if (kvEl) kvEl.hidden = true;
            if (jsonEl) jsonEl.hidden = false;
          }

          const modeBtn = detailRow.querySelector('[data-audit-mode-toggle]');
          if (modeBtn && kvEl && jsonEl) {
            modeBtn.addEventListener('click', () => {
              const showJson = jsonEl.hidden;
              jsonEl.hidden = !showJson;
              kvEl.hidden = showJson;
              modeBtn.textContent = showJson ? '键值对' : 'JSON';
            });
          }
        }

        const willOpen = !openSet.has(id);
        if (willOpen) openSet.add(id);
        else openSet.delete(id);

        row.classList.toggle('is-expanded', willOpen);
        detailRow.hidden = !willOpen;
        btn.classList.toggle('is-expanded', willOpen);
        btn.setAttribute('aria-expanded', String(willOpen));
        const label = willOpen ? '收起详情' : '展开详情';
        btn.setAttribute('title', label);
        btn.setAttribute('aria-label', label);
      });
    }

    syncAuditRows();
  }

  /**
   * Initializes tabs and password validation on /me/profile.
   */
  function initMeProfile() {
    const tabBtns = Array.from(document.querySelectorAll('[data-me-tab]'));
    const profilesPane = document.querySelector('[data-me-pane="profiles"]');
    const securityPane = document.querySelector('[data-me-pane="security"]');

    if (tabBtns.length > 0 && profilesPane && securityPane) {
      const activate = (tab) => {
        const isSec = tab === 'security';
        profilesPane.hidden = isSec;
        securityPane.hidden = !isSec;
        for (const b of tabBtns) {
          const active = b.getAttribute('data-me-tab') === tab;
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-selected', String(active));
        }
        syncSlidingControls();
      };
      for (const btn of tabBtns) {
        btn.addEventListener('click', () => activate(btn.getAttribute('data-me-tab') || 'profiles'));
      }
      if (window.location.hash === '#security') {
        activate('security');
      }
    }

    const pwForm = document.querySelector('[data-me-pw-form]');
    if (pwForm) {
      const curEl = pwForm.querySelector('#currentPassword');
      const newEl = pwForm.querySelector('#newPassword');
      if (curEl) curEl.addEventListener('input', () => setFieldError(curEl, ''));
      pwForm.addEventListener('submit', (event) => {
        let ok = true;
        if (curEl && !curEl.value) {
          setFieldError(curEl, '请输入当前密码');
          ok = false;
        }
        if (newEl && newEl.value.length < 6) {
          setFieldError(newEl, '新密码至少 6 位');
          ok = false;
        }
        if (!ok) event.preventDefault();
      });
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    initProgressAndForms();
    initShellNavigation();
    initCommandPalette();
    const askConfirm = initConfirmModal();
    initPasswordAndCopyTools();
    initDashboardTelemetry();
    initConfigStudio(askConfirm);
    initUsersDirectory();
    initAuditTimeline();
    initMeProfile();
    syncSlidingControls();
    window.addEventListener('resize', () => syncSlidingControls());
  });
})();
