// Users & Access / Change Password dialogs and role-aware UI for Server Mode accounts.
(function () {
  'use strict';

  const ROLE_LABELS = { viewer: 'Viewer', editor: 'Editor', admin: 'Admin' };
  const ROLE_ORDER = ['viewer', 'editor', 'admin'];
  const SCOPE_LABELS = { mcp: 'MCP', download: 'Slicer helper / download' };

  function currentAuth() {
    return typeof window.electron.currentUser === 'function' ? window.electron.currentUser() : null;
  }

  function isAdmin() {
    return (window.currentUserRole || 'admin') === 'admin';
  }

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (key === 'class') node.className = value;
      else if (key === 'disabled' || key === 'hidden') { if (value) node[key] = true; }
      else node.setAttribute(key, value);
    }
    if (text != null) node.textContent = text;
    return node;
  }

  function fmtDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
  }

  // ---- Role-aware UI. CSS driven so the renderer's own show/hide logic cannot undo it. ----
  const VIEWER_HIDDEN = [
    '#scan-directory-button', '#scan-stl-home-button', '#edit-mode-toggle', '#add-tag-button', '#save-search-button',
    // manager dialogs: create / detect controls and Spoolman settings (admin-only writes)
    '#filament-toggle-add-btn', '#printer-toggle-add-btn', '#printer-auto-detect-btn', '#parts-stock-toggle-add-btn',
    '#add-tag-manager-button', '#spoolman-setup-toggle', '#spoolman-test-button', '#spoolman-sync-button'
  ];

  window.applyRoleUi = function applyRoleUi(role) {
    document.body.dataset.role = role || 'admin';
    let style = document.getElementById('role-ui-style');
    if (!style) {
      style = el('style', { id: 'role-ui-style' });
      document.head.appendChild(style);
    }
    style.textContent = VIEWER_HIDDEN.length
      ? `body[data-role="viewer"] ${VIEWER_HIDDEN.join(', ')} { display: none !important; }`
      : '';
  };

  // ---- Users & Access ----
  let usersCache = [];
  let tokensCache = [];

  function setError(id, message) {
    const node = document.getElementById(id);
    if (node) node.textContent = message || '';
  }

  async function loadUsers() {
    usersCache = (await window.electron.usersList()) || [];
    tokensCache = (await window.electron.tokensList()) || [];
    renderUsers();
    renderTokens();
  }

  function renderUsers() {
    const host = document.getElementById('users-list');
    if (!host) return;
    host.replaceChildren();
    const me = currentAuth();
    const myId = me && me.user ? me.user.id : null;

    const table = el('table', { class: 'users-table' });
    const head = el('thead');
    const headRow = el('tr');
    ['User', 'Role', 'Status', 'Last sign-in', ''].forEach((label) => headRow.appendChild(el('th', {}, label)));
    head.appendChild(headRow);
    table.appendChild(head);
    const body = el('tbody');
    for (const user of usersCache) {
      const row = el('tr', { 'data-user-id': user.id });
      row.appendChild(el('td', {}, user.username));
      const roleCell = el('td');
      const roleSelect = el('select', { class: 'users-role', 'aria-label': `Role for ${user.username}` });
      for (const role of ROLE_ORDER) {
        const option = el('option', { value: role }, ROLE_LABELS[role]);
        if (role === user.role) option.selected = true;
        roleSelect.appendChild(option);
      }
      roleSelect.addEventListener('change', () => onRoleChange(user, roleSelect.value, roleSelect));
      roleCell.appendChild(roleSelect);
      row.appendChild(roleCell);

      const statusCell = el('td');
      statusCell.appendChild(el('span', { class: user.disabled ? 'users-status disabled' : 'users-status' }, user.disabled ? 'Disabled' : 'Active'));
      row.appendChild(statusCell);
      row.appendChild(el('td', {}, fmtDate(user.lastLoginAt)));

      const actions = el('td', { class: 'users-actions' });
      const toggle = el('button', { type: 'button', class: 'secondary-button', disabled: user.id === myId }, user.disabled ? 'Enable' : 'Disable');
      toggle.addEventListener('click', () => onToggleDisabled(user));
      const reset = el('button', { type: 'button', class: 'secondary-button' }, 'Reset password');
      reset.addEventListener('click', () => onResetPassword(user));
      const remove = el('button', { type: 'button', class: 'secondary-button users-danger', disabled: user.id === myId, title: user.id === myId ? 'You cannot delete your own account' : '' }, 'Delete');
      remove.addEventListener('click', () => onDeleteUser(user));
      actions.append(toggle, reset, remove);
      row.appendChild(actions);
      body.appendChild(row);
    }
    table.appendChild(body);
    host.appendChild(table);
  }

  function renderTokens() {
    const host = document.getElementById('tokens-list');
    if (!host) return;
    host.replaceChildren();
    if (!tokensCache.length) {
      host.appendChild(el('p', { class: 'setting-description' }, 'No API tokens yet.'));
      return;
    }
    const table = el('table', { class: 'users-table' });
    const head = el('thead');
    const headRow = el('tr');
    ['Token', 'Scope', 'User', 'Created', 'Last used', ''].forEach((label) => headRow.appendChild(el('th', {}, label)));
    head.appendChild(headRow);
    table.appendChild(head);
    const body = el('tbody');
    for (const token of tokensCache) {
      const row = el('tr');
      row.appendChild(el('td', { class: 'users-token-prefix' }, token.revokedAt ? `${token.prefix} (revoked)` : token.prefix));
      row.appendChild(el('td', {}, `${token.name} · ${SCOPE_LABELS[token.scope] || token.scope}`));
      row.appendChild(el('td', {}, token.username || `#${token.userId}`));
      row.appendChild(el('td', {}, fmtDate(token.createdAt)));
      row.appendChild(el('td', {}, fmtDate(token.lastUsedAt)));
      const actions = el('td', { class: 'users-actions' });
      const revoke = el('button', { type: 'button', class: 'secondary-button users-danger', disabled: !!token.revokedAt }, 'Revoke');
      revoke.addEventListener('click', async () => {
        revoke.disabled = true;
        try {
          await window.electron.tokensRevoke(token.id);
          await loadUsers();
        } catch (err) {
          revoke.disabled = false;
          setError('users-error', err.message || 'Could not revoke token');
        }
      });
      actions.appendChild(revoke);
      row.appendChild(actions);
      body.appendChild(row);
    }
    table.appendChild(body);
    host.appendChild(table);

    const userSelect = document.getElementById('tokens-user');
    if (userSelect) {
      const previous = userSelect.value;
      userSelect.replaceChildren();
      for (const user of usersCache) {
        const option = el('option', { value: String(user.id) }, user.disabled ? `${user.username} (disabled)` : user.username);
        if (String(user.id) === previous) option.selected = true;
        userSelect.appendChild(option);
      }
    }
  }

  async function onRoleChange(user, role, select) {
    try {
      await window.electron.usersUpdate({ id: user.id, role });
      await loadUsers();
    } catch (err) {
      select.value = user.role;
      setError('users-error', err.message || 'Could not change role');
    }
  }

  async function onToggleDisabled(user) {
    try {
      await window.electron.usersUpdate({ id: user.id, disabled: !user.disabled });
      await loadUsers();
    } catch (err) {
      setError('users-error', err.message || 'Could not update user');
    }
  }

  async function onResetPassword(user) {
    // window.prompt: the browser's own dialog, not the server-host native one.
    const password = window.prompt(`New password for ${user.username} (8–200 characters). Their other sessions will be signed out.`, '');
    if (password == null) return;
    try {
      await window.electron.usersSetPassword({ id: user.id, password });
      if (typeof window.showToast === 'function') window.showToast(`Password updated for ${user.username}`, { type: 'success' });
      setError('users-error', '');
    } catch (err) {
      setError('users-error', err.message || 'Could not set password');
    }
  }

  async function onDeleteUser(user) {
    if (!window.confirm(`Delete account "${user.username}"? Their sessions and API tokens are revoked.`)) return;
    try {
      await window.electron.usersDelete(user.id);
      await loadUsers();
    } catch (err) {
      setError('users-error', err.message || 'Could not delete user');
    }
  }

  function selectTab(name) {
    document.querySelectorAll('.users-tab').forEach((button) => {
      button.classList.toggle('active', button.dataset.tab === name);
    });
    const usersPane = document.getElementById('users-tab-users');
    const tokensPane = document.getElementById('users-tab-tokens');
    if (usersPane) usersPane.hidden = name !== 'users';
    if (tokensPane) tokensPane.hidden = name !== 'tokens';
  }

  async function revealToken(token) {
    const box = document.getElementById('tokens-reveal');
    const value = document.getElementById('tokens-reveal-value');
    if (!box || !value) return;
    value.textContent = token;
    box.hidden = false;
    try {
      await navigator.clipboard.writeText(token);
    } catch (_) { /* clipboard may be blocked; the token is still visible for manual copy */ }
  }

  function wireUsersDialog() {
    const dialog = document.getElementById('users-dialog');
    if (!dialog || dialog.dataset.wired) return;
    dialog.dataset.wired = '1';

    document.querySelectorAll('.users-tab').forEach((button) => {
      button.addEventListener('click', () => selectTab(button.dataset.tab));
    });

    const addForm = document.getElementById('users-add-form');
    addForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      setError('users-error', '');
      const username = document.getElementById('users-new-username').value.trim();
      const password = document.getElementById('users-new-password').value;
      const role = document.getElementById('users-new-role').value;
      try {
        await window.electron.usersCreate({ username, password, role });
        addForm.reset();
        await loadUsers();
        if (typeof window.showToast === 'function') window.showToast(`Added ${username}`, { type: 'success' });
      } catch (err) {
        setError('users-error', err.message || 'Could not add user');
      }
    });

    const tokenForm = document.getElementById('tokens-create-form');
    tokenForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      setError('users-error', '');
      document.getElementById('tokens-reveal').hidden = true;
      const userId = Number(document.getElementById('tokens-user').value);
      const name = document.getElementById('tokens-name').value.trim();
      const scope = document.getElementById('tokens-scope').value;
      try {
        const created = await window.electron.tokensCreate({ userId, name, scope });
        await revealToken(created.token);
        tokenForm.reset();
        await loadUsers();
      } catch (err) {
        setError('users-error', err.message || 'Could not create token');
      }
    });

    const copyButton = document.getElementById('tokens-copy');
    if (copyButton) {
      copyButton.addEventListener('click', async () => {
        const value = document.getElementById('tokens-reveal-value')?.textContent || '';
        try {
          await navigator.clipboard.writeText(value);
          copyButton.textContent = 'Copied';
          setTimeout(() => { copyButton.textContent = 'Copy'; }, 1500);
        } catch (_) { /* ignore */ }
      });
    }

    document.getElementById('users-dialog-close').addEventListener('click', () => {
      document.getElementById('tokens-reveal').hidden = true;
      dialog.close();
    });
    dialog.addEventListener('close', () => {
      const box = document.getElementById('tokens-reveal');
      if (box) box.hidden = true;
    });
  }

  window.openUsersDialog = async function openUsersDialog() {
    if (!isAdmin() || typeof window.electron.usersList !== 'function') return;
    const dialog = document.getElementById('users-dialog');
    if (!dialog) return;
    wireUsersDialog();
    setError('users-error', '');
    selectTab('users');
    dialog.showModal();
    try {
      await loadUsers();
    } catch (err) {
      setError('users-error', err.message || 'Could not load users');
    }
  };

  // ---- Change own password ----
  function wireChangePasswordDialog() {
    const dialog = document.getElementById('change-password-dialog');
    if (!dialog || dialog.dataset.wired) return;
    dialog.dataset.wired = '1';
    const form = document.getElementById('change-password-form');
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const errorNode = document.getElementById('change-password-error');
      errorNode.textContent = '';
      const currentPassword = document.getElementById('change-password-current').value;
      const newPassword = document.getElementById('change-password-new').value;
      const confirm = document.getElementById('change-password-confirm').value;
      if (newPassword !== confirm) {
        errorNode.textContent = 'The new passwords do not match.';
        return;
      }
      try {
        const res = await fetch('/api/auth/password', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ currentPassword, newPassword })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          errorNode.textContent = data.error || 'Could not change password.';
          return;
        }
        form.reset();
        dialog.close();
        if (typeof window.showToast === 'function') window.showToast('Password changed. Other sessions were signed out.', { type: 'success' });
      } catch (err) {
        errorNode.textContent = 'Could not reach the server.';
      }
    });
    document.getElementById('change-password-cancel').addEventListener('click', () => dialog.close());
  }

  window.openChangePasswordDialog = function openChangePasswordDialog() {
    const dialog = document.getElementById('change-password-dialog');
    if (!dialog) return;
    wireChangePasswordDialog();
    document.getElementById('change-password-error').textContent = '';
    dialog.showModal();
  };
})();
