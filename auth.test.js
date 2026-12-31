'use strict';

// HTTP behaviour of the Server Mode auth stack. Binds an ephemeral port and uses fetch.
//   ELECTRON_RUN_AS_NODE=1 npx electron auth.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const express = require('express');
const Database = require('better-sqlite3');
const users = require('./users');
const { createAuth, SESSION_COOKIE } = require('./auth');

function createHarness() {
  const db = new Database(':memory:');
  db.pragma('foreign_keys = ON');
  db.prepare('CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)').run();
  users.ensureSchema(db);
  const getSetting = (key) => {
    const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
    return row ? row.value : null;
  };
  const setSetting = (key, value) => {
    db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)').run(key, value == null ? '' : String(value));
  };
  const logs = [];
  const auth = createAuth({ db, getSetting, setSetting, log: { log: (m) => logs.push(m), warn: (m) => logs.push(m), error: (m) => logs.push(m) } });

  const app = express();
  app.use(auth.middleware);
  app.use('/api/auth', auth.router);
  app.get('/', (req, res) => res.type('html').send('<html>app shell</html>'));
  app.get('/login', (req, res) => res.type('html').send('<html>login</html>'));
  app.get('/login.html', (req, res) => res.type('html').send('<html>login</html>'));
  app.get('/login.js', (req, res) => type(res, 'js'));
  for (const asset of ['/styles.css', '/toast.css', '/toast.js', '/sw.js', '/logo.png', '/manifest.webmanifest']) {
    app.get(asset, (req, res) => res.send('asset'));
  }
  app.get('/main.js', (req, res) => type(res, 'js'));
  app.get('/api/ping', (req, res) => res.json({ ok: true, role: req.auth && req.auth.role }));
  app.get('/api/file/:p', (req, res) => res.send('file'));
  app.get('/api/download/:p', (req, res) => res.send('download'));
  app.post('/mcp', express.json(), (req, res) => res.json({ role: req.auth && req.auth.role }));
  app.get('/mcp/tools.png', (req, res) => res.send('not really an asset'));

  const server = http.createServer(app);
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const base = `http://127.0.0.1:${server.address().port}`;
      resolve({ db, auth, logs, base, close: () => new Promise((r) => server.close(r)) });
    });
  });
}

function type(res, kind) {
  return res.type(kind === 'js' ? 'application/javascript' : 'text/html').send('ok');
}

function cookieFrom(response) {
  const header = response.headers.get('set-cookie');
  if (!header) return null;
  const pair = header.split(';')[0];
  return { cookie: pair, raw: pair.slice(SESSION_COOKIE.length + 1), header };
}

async function call(base, path, { method = 'GET', body, cookie, headers = {}, redirect = 'manual' } = {}) {
  const h = { ...headers };
  if (cookie) h.Cookie = cookie;
  if (body !== undefined) h['Content-Type'] = 'application/json';
  const res = await fetch(base + path, {
    method,
    headers: h,
    redirect,
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  let json = null;
  try { json = await res.clone().json(); } catch (_) { /* not json */ }
  return { status: res.status, res, json, headers: res.headers };
}

test('first run: setup code is required and creates the first admin session', async (t) => {
  const h = await createHarness();
  t.after(() => h.close());
  const boot = await h.auth.bootstrapAdmin({});
  assert.equal(boot.setupRequired, true);
  assert.match(boot.setupCode, /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);

  let r = await call(h.base, '/api/auth/status');
  assert.equal(r.json.setupRequired, true);

  r = await call(h.base, '/api/auth/setup', { method: 'POST', body: { username: 'admin', password: 'admin-password-1', setupCode: 'NOPE' } });
  assert.equal(r.status, 403);

  r = await call(h.base, '/api/auth/setup', {
    method: 'POST',
    body: { username: 'admin', password: 'admin-password-1', setupCode: boot.setupCode.toLowerCase() }
  });
  assert.equal(r.status, 201, JSON.stringify(r.json));
  assert.equal(r.json.user.role, 'admin');
  const jar = cookieFrom(r.res);
  assert.ok(jar, 'session cookie set');
  assert.match(jar.header, /HttpOnly/);
  assert.match(jar.header, /SameSite=Lax/);
  assert.match(jar.header, /Path=\//);
  assert.doesNotMatch(jar.header, /Secure/, 'no Secure flag over plain http');

  r = await call(h.base, '/api/auth/setup', { method: 'POST', body: { username: 'x2', password: 'admin-password-1', setupCode: boot.setupCode } });
  assert.equal(r.status, 409, 'setup only once');

  r = await call(h.base, '/api/auth/me', { cookie: jar.cookie });
  assert.equal(r.json.user.username, 'admin');
});

test('unauthenticated browsers are redirected, API clients get 401, login assets stay public', async (t) => {
  const h = await createHarness();
  t.after(() => h.close());
  await users.createUser(h.db, { username: 'admin', password: 'admin-password-1', role: 'admin' });

  let r = await call(h.base, '/', { headers: { Accept: 'text/html,application/xhtml+xml' } });
  assert.equal(r.status, 302);
  assert.equal(r.res.headers.get('location'), '/login');

  r = await call(h.base, '/main.js', { headers: { Accept: 'text/html' } });
  assert.equal(r.status, 302, 'app source is not public');

  for (const p of ['/login', '/login.html', '/login.js', '/styles.css', '/logo.png', '/sw.js', '/manifest.webmanifest']) {
    r = await call(h.base, p);
    assert.equal(r.status, 200, p);
  }

  r = await call(h.base, '/api/ping');
  assert.equal(r.status, 401);
  assert.equal(r.json.code, 'UNAUTHENTICATED');
  r = await call(h.base, '/mcp', { method: 'POST', body: {} });
  assert.equal(r.status, 401);
  // Asset-looking paths under /api and /mcp are still protected.
  for (const p of ['/api/file/secret.png', '/api/download/thing.jpg', '/mcp/tools.png', '/api/auth/me']) {
    r = await call(h.base, p);
    assert.equal(r.status, 401, p);
  }
});

test('login, me, logout round-trip', async (t) => {
  const h = await createHarness();
  t.after(() => h.close());
  await users.createUser(h.db, { username: 'editor', password: 'editor-password-1', role: 'editor' });

  let r = await call(h.base, '/api/auth/login', { method: 'POST', body: { username: 'editor', password: 'wrong' } });
  assert.equal(r.status, 401);
  assert.equal(r.json.error, 'Invalid username or password.');

  r = await call(h.base, '/api/auth/login', { method: 'POST', body: { username: 'nobody', password: 'wrong' } });
  assert.equal(r.status, 401);
  assert.equal(r.json.error, 'Invalid username or password.', 'unknown users get the same message');

  r = await call(h.base, '/api/auth/login', { method: 'POST', body: { username: 'editor', password: 'editor-password-1' } });
  assert.equal(r.status, 200);
  const jar = cookieFrom(r.res);
  assert.equal(r.json.user.role, 'editor');

  r = await call(h.base, '/api/auth/me', { cookie: jar.cookie });
  assert.equal(r.json.role, 'editor');
  r = await call(h.base, '/api/ping', { cookie: jar.cookie });
  assert.deepEqual(r.json, { ok: true, role: 'editor' });
  r = await call(h.base, '/', { cookie: jar.cookie, headers: { Accept: 'text/html' } });
  assert.equal(r.status, 200, 'authenticated navigation reaches the app');

  r = await call(h.base, '/api/auth/logout', { method: 'POST', cookie: jar.cookie });
  assert.equal(r.json.ok, true);
  assert.match(r.res.headers.get('set-cookie'), /Max-Age=0/);
  r = await call(h.base, '/api/auth/me', { cookie: jar.cookie });
  assert.equal(r.status, 401, 'session is gone server-side');
});

test('repeated failures lock the account out for the window', async (t) => {
  const h = await createHarness();
  t.after(() => h.close());
  await users.createUser(h.db, { username: 'admin', password: 'admin-password-1', role: 'admin' });
  let r;
  for (let i = 0; i < 5; i++) {
    r = await call(h.base, '/api/auth/login', { method: 'POST', body: { username: 'admin', password: 'wrong' } });
    assert.equal(r.status, 401);
  }
  r = await call(h.base, '/api/auth/login', { method: 'POST', body: { username: 'admin', password: 'admin-password-1' } });
  assert.equal(r.status, 429, 'correct password is refused while locked');
  assert.ok(r.res.headers.get('retry-after'));
  r = await call(h.base, '/api/auth/login', { method: 'POST', body: { username: 'other', password: 'wrong' } });
  assert.equal(r.status, 401, 'a different account from the same IP is still tried');
});

test('disabled users lose access', async (t) => {
  const h = await createHarness();
  t.after(() => h.close());
  const admin = await users.createUser(h.db, { username: 'admin', password: 'admin-password-1', role: 'admin' });
  const viewer = await users.createUser(h.db, { username: 'viewer', password: 'viewer-password-1', role: 'viewer' });
  let r = await call(h.base, '/api/auth/login', { method: 'POST', body: { username: 'viewer', password: 'viewer-password-1' } });
  const jar = cookieFrom(r.res);
  assert.equal(r.status, 200);
  users.setDisabled(h.db, viewer.id, true);
  r = await call(h.base, '/api/auth/me', { cookie: jar.cookie });
  assert.equal(r.status, 401);
  r = await call(h.base, '/api/auth/login', { method: 'POST', body: { username: 'viewer', password: 'viewer-password-1' } });
  assert.equal(r.json.error, 'This account is disabled.');
  assert.ok(admin);
});

test('cross-origin state-changing requests are refused', async (t) => {
  const h = await createHarness();
  t.after(() => h.close());
  await users.createUser(h.db, { username: 'admin', password: 'admin-password-1', role: 'admin' });
  const body = { username: 'admin', password: 'admin-password-1' };
  let r = await call(h.base, '/api/auth/login', { method: 'POST', body, headers: { Origin: 'https://evil.example' } });
  assert.equal(r.status, 403);
  r = await call(h.base, '/api/auth/login', { method: 'POST', body, headers: { Origin: h.base } });
  assert.equal(r.status, 200, 'same-origin request is fine');
  const jar = cookieFrom(r.res);
  r = await call(h.base, '/api/auth/logout', { method: 'POST', cookie: jar.cookie, headers: { Origin: 'https://evil.example' } });
  assert.equal(r.status, 403);
});

test('bearer tokens are confined to their scope and never count as browser sessions', async (t) => {
  const h = await createHarness();
  t.after(() => h.close());
  const user = await users.createUser(h.db, { username: 'agent', password: 'agent-password-1', role: 'editor' });
  const mcp = users.createApiToken(h.db, user.id, { scope: 'mcp' }).token;
  const download = users.createApiToken(h.db, user.id, { scope: 'download' }).token;
  const bearer = (token) => ({ Authorization: `Bearer ${token}` });

  let r = await call(h.base, '/mcp', { method: 'POST', body: {}, headers: bearer(mcp) });
  assert.equal(r.status, 200);
  assert.equal(r.json.role, 'editor');
  r = await call(h.base, '/api/file/x.png', { headers: bearer(mcp) });
  assert.equal(r.status, 403, 'mcp token cannot read files');
  r = await call(h.base, '/api/auth/me', { headers: bearer(mcp) });
  assert.equal(r.status, 403, 'tokens are not sessions: mcp scope does not open /api/auth');
  r = await call(h.base, '/api/auth/logout', { method: 'POST', body: {}, headers: bearer(download) });
  assert.equal(r.status, 403, 'download scope does not open /api/auth either');

  r = await call(h.base, '/api/download/x.stl', { headers: bearer(download) });
  assert.equal(r.status, 200);
  r = await call(h.base, '/api/file/x.png', { headers: bearer(download) });
  assert.equal(r.status, 200);
  r = await call(h.base, '/api/download/x.stl', { method: 'POST', body: {}, headers: bearer(download) });
  assert.equal(r.status, 403, 'download scope is read-only');
  r = await call(h.base, '/mcp', { method: 'POST', body: {}, headers: bearer(download) });
  assert.equal(r.status, 403, 'download token cannot reach mcp');
  r = await call(h.base, '/api/ping', { headers: bearer(download) });
  assert.equal(r.status, 403);

  r = await call(h.base, '/mcp', { method: 'POST', body: {}, headers: bearer('pv_bogus') });
  assert.equal(r.status, 401);

  users.setDisabled(h.db, user.id, true);
  r = await call(h.base, '/api/download/x.stl', { headers: bearer(download) });
  assert.equal(r.status, 401, 'disabled user invalidates tokens');
});

test('cookie gets the Secure flag behind https, and password change revokes other sessions', async (t) => {
  const h = await createHarness();
  t.after(() => h.close());
  await users.createUser(h.db, { username: 'admin', password: 'admin-password-1', role: 'admin' });
  const https = { 'X-Forwarded-Proto': 'https' };
  let r = await call(h.base, '/api/auth/login', { method: 'POST', body: { username: 'admin', password: 'admin-password-1' }, headers: https });
  assert.match(cookieFrom(r.res).header, /Secure/);

  const first = cookieFrom(r.res).cookie;
  r = await call(h.base, '/api/auth/login', { method: 'POST', body: { username: 'admin', password: 'admin-password-1' } });
  const second = cookieFrom(r.res).cookie;

  r = await call(h.base, '/api/auth/password', { method: 'POST', cookie: first, body: { currentPassword: 'nope', newPassword: 'another-password-1' } });
  assert.equal(r.status, 403);
  r = await call(h.base, '/api/auth/password', { method: 'POST', cookie: first, body: { currentPassword: 'admin-password-1', newPassword: 'short' } });
  assert.equal(r.status, 500, 'policy violation surfaces as an error');
  r = await call(h.base, '/api/auth/password', { method: 'POST', cookie: first, body: { currentPassword: 'admin-password-1', newPassword: 'another-password-1' } });
  assert.equal(r.json.ok, true);

  r = await call(h.base, '/api/auth/me', { cookie: first });
  assert.equal(r.status, 200, 'the current session survives');
  r = await call(h.base, '/api/auth/me', { cookie: second });
  assert.equal(r.status, 401, 'other sessions are revoked');
  r = await call(h.base, '/api/auth/login', { method: 'POST', body: { username: 'admin', password: 'another-password-1' } });
  assert.equal(r.status, 200, 'new password works');
});

test('bootstrapAdmin seeds from the environment when asked', async (t) => {
  const h = await createHarness();
  t.after(() => h.close());
  const seeded = await h.auth.bootstrapAdmin({ PRINTVENTORY_ADMIN_USER: 'root', PRINTVENTORY_ADMIN_PASSWORD: 'root-password-1' });
  assert.deepEqual(seeded, { setupRequired: false, seeded: true, username: 'root' });
  assert.equal(users.countUsers(h.db), 1);
  assert.equal((await users.verifyLogin(h.db, 'root', 'root-password-1')).user.role, 'admin');

  const again = await h.auth.bootstrapAdmin({ PRINTVENTORY_ADMIN_USER: 'x', PRINTVENTORY_ADMIN_PASSWORD: 'y' });
  assert.equal(again.setupRequired, false, 'nothing to do once a user exists');

  const bad = await h.auth.bootstrapAdmin({ PRINTVENTORY_ADMIN_USER: 'ok', PRINTVENTORY_ADMIN_PASSWORD: 'short' });
  const other = await createHarness();
  t.after(() => other.close());
  const fallback = await other.auth.bootstrapAdmin({ PRINTVENTORY_ADMIN_USER: 'ok', PRINTVENTORY_ADMIN_PASSWORD: 'short' });
  assert.equal(fallback.setupRequired, true, 'invalid env password falls back to the setup code');
  assert.ok(fallback.setupCode);
  assert.equal(bad.setupRequired, false);

  const noEnv = await createHarness();
  t.after(() => noEnv.close());
  const first = await noEnv.auth.bootstrapAdmin({});
  assert.ok(first.setupCode, 'setup code issued and logged by the caller');
  const second = await noEnv.auth.bootstrapAdmin({});
  assert.equal(second.setupCode, null, 'code is not regenerated on restart');
  assert.equal(second.setupRequired, true);
});
