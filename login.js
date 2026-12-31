// Sign-in / first-run setup for Server Mode. Standalone page: no app scripts, no WebSocket.
(function () {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  const loginForm = document.getElementById('login-form');
  const setupForm = document.getElementById('setup-form');
  const banner = document.getElementById('banner');
  const loginError = document.getElementById('login-error');
  const setupError = document.getElementById('setup-error');
  const loginButton = document.getElementById('login-button');
  const setupButton = document.getElementById('setup-button');

  // Only follow a `next` that is a path on this origin.
  function nextPath() {
    const next = params.get('next');
    if (!next || !next.startsWith('/') || next.startsWith('//') || next.startsWith('/login')) return '/';
    return next;
  }

  function showBanner() {
    const reason = params.get('reason');
    if (reason === 'expired') banner.textContent = 'Your session expired. Sign in to continue.';
    else if (reason === 'revoked') banner.textContent = 'You were signed out because your account or role changed.';
    else if (reason === 'loggedout') banner.textContent = 'You have signed out.';
  }

  async function post(url, body) {
    const res = await fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    let data = null;
    try { data = await res.json(); } catch (_) { /* non-JSON */ }
    return { status: res.status, data };
  }

  function messageFor(result, fallback) {
    if (result.status === 429) return 'Too many failed attempts. Wait a few minutes and try again.';
    return (result.data && result.data.error) || fallback;
  }

  function fieldValues(form) {
    return {
      username: form.querySelector('[name=username]').value.trim(),
      password: form.querySelector('[name=password]').value
    };
  }

  function setLoading(button, loading) {
    button.disabled = loading;
    button.textContent = loading ? 'Please wait…' : button.dataset.label;
  }

  loginButton.dataset.label = loginButton.textContent;
  setupButton.dataset.label = setupButton.textContent;

  loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    loginError.textContent = '';
    setLoading(loginButton, true);
    try {
      const result = await post('/api/auth/login', fieldValues(loginForm));
      if (result.status === 200) {
        window.location.replace(nextPath());
        return;
      }
      setLoading(loginButton, false);
      loginError.textContent = messageFor(result, 'Sign-in failed.');
      if (result.status === 429) {
        const retry = result.data && result.data.retryAfter;
        if (retry) loginError.textContent += ` (about ${Math.ceil(retry / 60)} minutes)`;
      }
    } catch (err) {
      setLoading(loginButton, false);
      loginError.textContent = 'Could not reach the server.';
    }
  });

  setupForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    setupError.textContent = '';
    setLoading(setupButton, true);
    try {
      const result = await post('/api/auth/setup', {
        ...fieldValues(setupForm),
        setupCode: document.getElementById('setup-code').value.trim()
      });
      if (result.status === 201) {
        window.location.replace('/');
        return;
      }
      setLoading(setupButton, false);
      setupError.textContent = messageFor(result, 'Setup failed.');
    } catch (err) {
      setLoading(setupButton, false);
      setupError.textContent = 'Could not reach the server.';
    }
  });

  (async function init() {
    showBanner();
    try {
      const res = await fetch('/api/auth/status', { credentials: 'same-origin', cache: 'no-store' });
      const status = await res.json();
      if (status.authenticated) {
        window.location.replace(nextPath());
        return;
      }
      if (status.setupRequired) {
        loginForm.hidden = true;
        setupForm.hidden = false;
        document.getElementById('setup-username').focus();
      }
    } catch (err) {
      loginError.textContent = 'Could not reach the server. Refresh to try again.';
    }
  })();
})();
