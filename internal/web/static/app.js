/**
 * @fileoverview Interactive UX controller for the Breeze Mint OpenVPN Admin
 * console: top progress bar, floating toasts, responsive drawer, Ctrl+K quick
 * command palette, custom accessible confirmation dialog, clipboard copy chips,
 * password visibility/generator/strength meter, live AJAX config diff viewer,
 * segmented filtering, view-mode persistence, and animated KPI counters.
 */

'use strict';

(() => {
  const STORAGE_USER_VIEW = 'ovpn_admin_user_view';

  /**
   * Displays a floating, auto-dismissing toast notification.
   * @param {string} message
   * @param {string=} kind 'info' | 'error'
   */
  function showToast(message, kind = 'info') {
    const stack = document.querySelector('[data-toast-stack]');
    if (!stack || !message) return;

    const toast = document.createElement('div');
    toast.className = `toast${kind === 'error' ? ' is-error' : ''}`;
    const span = document.createElement('span');
    span.textContent = message;
    toast.appendChild(span);
    stack.appendChild(toast);

    window.setTimeout(() => {
      toast.classList.add('is-leaving');
      window.setTimeout(() => toast.remove(), 240);
    }, 3200);
  }

  /**
   * Copies text to the clipboard with graceful fallback and toast feedback.
   * @param {string} text
   */
  async function copyToClipboard(text) {
    if (!text) return;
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
      showToast('已复制到剪贴板');
    } catch {
      showToast('复制失败，请手动选择复制', 'error');
    }
  }

  /**
   * Renders unified diff text into numbered, color-coded DOM rows and computes
   * +/- line statistics.
   * @param {Element} viewerEl
   * @param {string} rawDiff
   * @param {?Element} statsEl
   */
  function renderStructuredDiff(viewerEl, rawDiff, statsEl) {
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
      statsEl.innerHTML = '';
      const addSpan = document.createElement('span');
      addSpan.className = 'diff-stat-add';
      addSpan.textContent = `+${added}`;
      const delSpan = document.createElement('span');
      delSpan.className = 'diff-stat-del';
      delSpan.textContent = `-${removed}`;
      statsEl.appendChild(addSpan);
      statsEl.appendChild(delSpan);
    }
  }

  /**
   * Evaluates password entropy heuristic on a 0..4 scale.
   * @param {string} val
   * @return {{score: number, label: string}}
   */
  function evaluatePasswordStrength(val) {
    if (!val) return {score: 0, label: '待输入'};
    if (val.length < 6) return {score: 1, label: '过短 (需至少 6 位)'};

    let classes = 0;
    if (/[a-z]/.test(val)) classes += 1;
    if (/[A-Z]/.test(val)) classes += 1;
    if (/[0-9]/.test(val)) classes += 1;
    if (/[^a-zA-Z0-9]/.test(val)) classes += 1;

    if (val.length >= 14 && classes >= 3) return {score: 4, label: '极高强度'};
    if (val.length >= 10 && classes >= 3) return {score: 3, label: '良好强度'};
    if (val.length >= 8 && classes >= 2) return {score: 2, label: '中等强度'};
    return {score: 1, label: '基础强度'};
  }

  /**
   * Generates a cryptographically random 16-character alphanumeric+symbol password.
   * @return {string}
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
   * Initializes navigation top progress bar and form submit loading states.
   */
  function initProgressAndForms() {
    const bar = document.querySelector('[data-top-progress]');
    document.addEventListener('click', (event) => {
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
        const submitter = event.submitter || form.querySelector('button[type="submit"]');
        if (submitter && !submitter.hasAttribute('data-ajax-preview')) {
          submitter.classList.add('is-busy');
          if (bar) bar.classList.add('is-loading');
        }
      });
    }
  }

  /**
   * Initializes mobile responsive drawer sidebar.
   */
  function initMobileSidebar() {
    const sidebar = document.querySelector('[data-sidebar]');
    const backdrop = document.querySelector('[data-sidebar-backdrop]');
    const toggleBtn = document.querySelector('[data-toggle-sidebar]');
    if (!sidebar || !backdrop || !toggleBtn) return;

    const closeDrawer = () => {
      sidebar.classList.remove('is-open');
      backdrop.classList.remove('is-open');
    };
    toggleBtn.addEventListener('click', () => {
      const open = sidebar.classList.toggle('is-open');
      backdrop.classList.toggle('is-open', open);
    });
    backdrop.addEventListener('click', closeDrawer);
  }

  /**
   * Initializes the Ctrl+K / Cmd+K global command palette.
   */
  function initCommandPalette() {
    const modal = document.querySelector('[data-cmd-modal]');
    const input = document.querySelector('[data-cmd-input]');
    const list = document.querySelector('[data-cmd-list]');
    if (!modal || !input || !list) return;

    const items = Array.from(list.querySelectorAll('.cmd-item'));
    let activeIdx = 0;

    const visibleItems = () => items.filter((el) => el.style.display !== 'none');

    const syncHighlight = () => {
      const vis = visibleItems();
      if (activeIdx >= vis.length) activeIdx = 0;
      if (activeIdx < 0) activeIdx = Math.max(0, vis.length - 1);
      for (const el of items) el.classList.remove('is-selected');
      if (vis[activeIdx]) vis[activeIdx].classList.add('is-selected');
    };

    const openPalette = () => {
      modal.classList.add('is-open');
      modal.setAttribute('aria-hidden', 'false');
      input.value = '';
      for (const el of items) el.style.display = '';
      activeIdx = 0;
      syncHighlight();
      window.setTimeout(() => input.focus(), 30);
    };

    const closePalette = () => {
      modal.classList.remove('is-open');
      modal.setAttribute('aria-hidden', 'true');
    };

    for (const trigger of document.querySelectorAll('[data-open-cmd]')) {
      trigger.addEventListener('click', openPalette);
    }

    modal.addEventListener('click', (event) => {
      if (event.target === modal) closePalette();
    });

    input.addEventListener('input', () => {
      const q = input.value.trim().toLowerCase();
      for (const item of items) {
        const hay = `${item.textContent} ${item.getAttribute('data-cmd-keywords') || ''}`.toLowerCase();
        item.style.display = !q || hay.includes(q) ? '' : 'none';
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
        if (modal.classList.contains('is-open')) {
          closePalette();
        } else {
          openPalette();
        }
        return;
      }
      if (!modal.classList.contains('is-open')) return;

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
   * Replaces native window.confirm on form[data-confirm] with an accessible
   * spring-animated modal dialog.
   */
  function initConfirmModal() {
    const modal = document.querySelector('[data-confirm-modal]');
    const msgEl = document.querySelector('[data-confirm-message]');
    const cancelBtn = document.querySelector('[data-confirm-cancel]');
    const acceptBtn = document.querySelector('[data-confirm-accept]');

    let pendingForm = null;
    const closeConfirm = () => {
      if (!modal) return;
      modal.classList.remove('is-open');
      modal.setAttribute('aria-hidden', 'true');
      pendingForm = null;
    };

    if (modal && cancelBtn && acceptBtn) {
      cancelBtn.addEventListener('click', closeConfirm);
      modal.addEventListener('click', (event) => {
        if (event.target === modal) closeConfirm();
      });
      acceptBtn.addEventListener('click', () => {
        if (!pendingForm) return;
        const target = pendingForm;
        target.dataset.confirmed = 'true';
        closeConfirm();
        if (typeof target.requestSubmit === 'function') {
          target.requestSubmit();
        } else {
          target.submit();
        }
      });
      document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && modal.classList.contains('is-open')) {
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
        const message = form.getAttribute('data-confirm') || '确认执行该操作？';
        if (!modal || !msgEl) {
          if (!window.confirm(message)) event.preventDefault();
          return;
        }
        event.preventDefault();
        pendingForm = form;
        msgEl.textContent = message;
        modal.classList.add('is-open');
        modal.setAttribute('aria-hidden', 'false');
        window.setTimeout(() => acceptBtn.focus(), 30);
      });
    }
  }

  /**
   * Initializes password visibility toggles, strength meters, random password
   * generators, and clipboard copy triggers.
   */
  function initPasswordAndCopyTools() {
    document.addEventListener('click', (event) => {
      const copyChip = event.target.closest('[data-copy]');
      if (copyChip) {
        copyToClipboard(copyChip.getAttribute('data-copy') || '');
        return;
      }
      const copyTextEl = event.target.closest('[data-copy-text]');
      if (copyTextEl) {
        copyToClipboard(copyTextEl.getAttribute('data-copy-text') || '');
        return;
      }

      const toggleBtn = event.target.closest('[data-toggle-password]');
      if (toggleBtn) {
        const input = document.getElementById(toggleBtn.getAttribute('data-toggle-password') || '');
        if (input) {
          input.type = input.type === 'password' ? 'text' : 'password';
          input.focus();
        }
        return;
      }

      const genBtn = event.target.closest('[data-gen-password]');
      if (genBtn) {
        const input = document.getElementById(genBtn.getAttribute('data-gen-password') || '');
        if (input) {
          const generated = generateStrongPassword();
          input.value = generated;
          input.type = 'text';
          input.dispatchEvent(new Event('input', {bubbles: true}));
          copyToClipboard(generated);
          showToast('已生成随机高强度密码并复制到剪贴板');
        }
      }
    });

    for (const input of document.querySelectorAll('[data-strength-target]')) {
      const meter = document.getElementById(input.getAttribute('data-strength-target') || '');
      if (!meter) continue;
      const labelEl = meter.querySelector('[data-strength-label]');
      input.addEventListener('input', () => {
        const {score, label} = evaluatePasswordStrength(input.value);
        meter.setAttribute('data-score', String(score));
        if (labelEl) labelEl.textContent = label;
      });
    }
  }

  /**
   * Initializes live AJAX diff preview and dirty-state tracking on /config.
   */
  function initConfigStudio() {
    const existingViewer = document.querySelector('[data-diff-viewer]');
    if (existingViewer) {
      const statsEl = document.querySelector('[data-diff-stats]');
      renderStructuredDiff(existingViewer, existingViewer.textContent || '', statsEl);
    }

    const copyDiffBtn = document.querySelector('[data-copy-diff]');
    let latestRawDiff = existingViewer ? (existingViewer.textContent || '') : '';
    if (copyDiffBtn) {
      copyDiffBtn.addEventListener('click', () => copyToClipboard(latestRawDiff));
    }

    const form = document.querySelector('[data-config-form]');
    if (!form) return;

    const dirtyPill = document.querySelector('[data-dirty-indicator]');
    const statusPill = document.querySelector('[data-config-status-pill]');
    const diffContainer = document.querySelector('[data-diff-container]');
    const previewBtn = form.querySelector('[data-ajax-preview]');

    const serializeForm = () => new URLSearchParams(new FormData(form)).toString();
    const initialSnapshot = serializeForm();

    form.addEventListener('input', () => {
      if (dirtyPill) {
        dirtyPill.classList.toggle('is-visible', serializeForm() !== initialSnapshot);
      }
    });

    if (!previewBtn || !diffContainer) return;

    previewBtn.addEventListener('click', async (event) => {
      event.preventDefault();
      previewBtn.classList.add('is-busy');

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
            'X-CSRF-Token': csrfToken,
          },
          body: JSON.stringify(payload),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          const errMsg = data.message || data.reason || '参数校验未通过';
          if (statusPill) {
            statusPill.className = 'status-pill is-danger';
            statusPill.textContent = '校验未通过';
          }
          showToast(errMsg, 'error');
          return;
        }

        latestRawDiff = data.preview?.diff || '';
        diffContainer.innerHTML = `
          <div class="diff-box">
            <div class="diff-toolbar">
              <span class="meta">server.conf 实时变更行对比</span>
              <div class="diff-stats" data-diff-stats></div>
            </div>
            <div class="diff-lines" data-diff-viewer></div>
          </div>
        `;
        const viewer = diffContainer.querySelector('[data-diff-viewer]');
        const stats = diffContainer.querySelector('[data-diff-stats]');
        if (viewer) renderStructuredDiff(viewer, latestRawDiff, stats);
        if (copyDiffBtn) copyDiffBtn.style.display = '';

        if (statusPill) {
          statusPill.className = 'status-pill is-warning';
          statusPill.textContent = '已生成预览 (未落盘)';
        }
        showToast('Diff 预览已实时更新');
      } catch {
        // Fall back to standard server-side form submission if fetch fails.
        form.action = '/config/preview';
        form.submit();
      } finally {
        previewBtn.classList.remove('is-busy');
      }
    });
  }

  /**
   * Initializes multi-faceted filtering and card/table view switching on /users.
   */
  function initUsersDirectory() {
    const container = document.querySelector('[data-users-container]');
    if (!container) return;

    const searchInput = container.querySelector('[data-user-filter]');
    const statusBtns = Array.from(container.querySelectorAll('[data-user-status-filter]'));
    const viewBtns = Array.from(container.querySelectorAll('[data-view-switch]'));
    const allItems = Array.from(container.querySelectorAll('[data-user-item]'));
    const emptyEl = container.querySelector('[data-user-filter-empty]');
    const countEl = document.querySelector('[data-user-visible-count]');

    let activeFilter = 'all';

    const savedMode = window.localStorage.getItem(STORAGE_USER_VIEW);
    if (savedMode === 'table' || savedMode === 'cards') {
      container.setAttribute('data-view-mode', savedMode);
      for (const b of viewBtns) {
        b.classList.toggle('is-active', b.getAttribute('data-view-switch') === savedMode);
      }
    }

    for (const btn of viewBtns) {
      btn.addEventListener('click', () => {
        const mode = btn.getAttribute('data-view-switch') || 'cards';
        container.setAttribute('data-view-mode', mode);
        window.localStorage.setItem(STORAGE_USER_VIEW, mode);
        for (const b of viewBtns) b.classList.toggle('is-active', b === btn);
      });
    }

    const applyFilter = () => {
      const keyword = (searchInput ? searchInput.value : '').trim().toLowerCase();
      let matchedCards = 0;

      for (const item of allItems) {
        const status = (item.getAttribute('data-user-status') || '').toLowerCase();
        const role = (item.getAttribute('data-user-role') || '').toLowerCase();
        const hay = (item.getAttribute('data-user-search') || '').toLowerCase();

        const statusMatch =
          activeFilter === 'all' ||
          (activeFilter === 'admin' ? role === 'admin' : status === activeFilter);
        const textMatch = !keyword || hay.includes(keyword);
        const show = statusMatch && textMatch;
        item.style.display = show ? '' : 'none';
        if (show && item.tagName === 'ARTICLE') {
          matchedCards += 1;
        }
      }

      if (countEl) countEl.textContent = String(matchedCards);
      if (emptyEl) emptyEl.style.display = matchedCards === 0 && allItems.length > 0 ? '' : 'none';
    };

    for (const btn of statusBtns) {
      btn.addEventListener('click', () => {
        activeFilter = btn.getAttribute('data-user-status-filter') || 'all';
        for (const b of statusBtns) b.classList.toggle('is-active', b === btn);
        applyFilter();
      });
    }

    if (searchInput) {
      searchInput.addEventListener('input', applyFilter);
    }
  }

  /**
   * Initializes live category filtering and JSON detail expansion on /audit.
   */
  function initAuditTimeline() {
    const rows = Array.from(document.querySelectorAll('[data-audit-row]'));
    if (rows.length === 0) return;

    const catBtns = Array.from(document.querySelectorAll('[data-audit-cat]'));
    const searchInput = document.querySelector('[data-audit-filter]');
    const emptyEl = document.querySelector('[data-audit-filter-empty]');
    const countEl = document.querySelector('[data-audit-visible-count]');

    let activePrefix = 'all';

    const applyAuditFilter = () => {
      const q = (searchInput ? searchInput.value : '').trim().toLowerCase();
      let visible = 0;

      for (const row of rows) {
        const action = (row.getAttribute('data-audit-action') || '').toLowerCase();
        const hay = (row.getAttribute('data-audit-search') || '').toLowerCase();
        const catOk = activePrefix === 'all' || action.startsWith(activePrefix);
        const qOk = !q || hay.includes(q);
        const show = catOk && qOk;
        row.style.display = show ? '' : 'none';
        if (show) visible += 1;
      }

      if (countEl) countEl.textContent = String(visible);
      if (emptyEl) emptyEl.style.display = visible === 0 ? '' : 'none';
    };

    for (const btn of catBtns) {
      btn.addEventListener('click', () => {
        activePrefix = btn.getAttribute('data-audit-cat') || 'all';
        for (const b of catBtns) b.classList.toggle('is-active', b === btn);
        applyAuditFilter();
      });
    }

    if (searchInput) {
      searchInput.addEventListener('input', applyAuditFilter);
    }

    for (const btn of document.querySelectorAll('[data-toggle-details]')) {
      btn.addEventListener('click', () => {
        const cell = btn.closest('td');
        const pre = cell ? cell.querySelector('.json-details') : null;
        if (!pre) return;
        const willOpen = pre.hasAttribute('hidden');
        if (willOpen) {
          try {
            pre.textContent = JSON.stringify(JSON.parse(pre.textContent || '{}'), null, 2);
          } catch {
            // Keep raw string if already formatted or non-JSON.
          }
          pre.removeAttribute('hidden');
          btn.textContent = '收起';
        } else {
          pre.setAttribute('hidden', '');
          btn.textContent = '详情';
        }
      });
    }
  }

  /**
   * Smoothly animates integer KPI metrics on initial page reveal.
   */
  function initCountUpMetrics() {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

    for (const el of document.querySelectorAll('[data-countup]')) {
      const target = Number.parseInt(el.getAttribute('data-countup') || '0', 10);
      if (!Number.isFinite(target) || target <= 0) continue;

      const duration = 520;
      const start = performance.now();
      const tick = (now) => {
        const progress = Math.min(1, (now - start) / duration);
        const eased = 1 - Math.pow(1 - progress, 3);
        el.textContent = String(Math.round(target * eased));
        if (progress < 1) window.requestAnimationFrame(tick);
      };
      window.requestAnimationFrame(tick);
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    initProgressAndForms();
    initMobileSidebar();
    initCommandPalette();
    initConfirmModal();
    initPasswordAndCopyTools();
    initConfigStudio();
    initUsersDirectory();
    initAuditTimeline();
    initCountUpMetrics();
  });
})();
