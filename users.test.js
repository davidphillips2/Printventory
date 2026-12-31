'use strict';

// SQLite cases need Electron's better-sqlite3 binary:
//   $env:ELECTRON_RUN_AS_NODE='1'; npx electron users.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const Database = require('better-sqlite3');
const users = require('./users');

function createDb() {
  const db = new Database(':memory:');
  db.pragma('foreign_keys = ON');
  users.ensureSchema(db);
  users.ensureSchema(db); // idempotent
  return db;
}

const admin = { username: 'admin', password: 'correct horse battery', role: 'admin' };
const editor = { username: 'editor', password: 'editor-password-1', role: 'editor' };

test('ensureSchema creates the three tables', () => {
  const db = createDb();
  const names = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('users','sessions','api_tokens') ORDER BY name").all().map((r) => r.name);
  assert.deepEqual(names, ['api_tokens', 'sessions', 'users']);
});

test('createUser stores a salted scrypt hash and never returns it', async () => {
  const db = createDb();
  const user = await users.createUser(db, admin);
  assert.equal(user.username, 'admin');
  assert.equal(user.role, 'admin');
  assert.equal(user.disabled, false);
  assert.equal('password_hash' in user, false);
  const row = users.getUserByUsername(db, 'ADMIN'); // case-insensitive lookup
  assert.ok(row.password_hash.startsWith('scrypt$32768$8$1$'));
  await users.createUser(db, editor);
  assert.notEqual(row.password_hash, users.getUserByUsername(db, 'editor').password_hash, 'per-user salt');
});

test('createUser enforces username, password and role policy', async () => {
  const db = createDb();
  await assert.rejects(users.createUser(db, { ...admin, username: 'ab' }), /3-32/);
  await assert.rejects(users.createUser(db, { ...admin, username: 'bad name!' }), /3-32/);
  await assert.rejects(users.createUser(db, { ...admin, username: 'a'.repeat(33) }), /3-32/);
  await assert.rejects(users.createUser(db, { ...admin, password: 'short' }), /8 and 200/);
  await assert.rejects(users.createUser(db, { ...admin, password: 'x'.repeat(201) }), /8 and 200/);
  await assert.rejects(users.createUser(db, { ...admin, password: 12345678 }), /8 and 200/);
  await assert.rejects(users.createUser(db, { ...admin, role: 'owner' }), /viewer, editor or admin/);
  await users.createUser(db, admin);
  await assert.rejects(users.createUser(db, { ...admin, password: 'another-pass-1' }), (err) => err.code === 'DUPLICATE_USERNAME');
});

test('verifyPassword round-trips and rejects wrong passwords', async () => {
  const hash = await users.hashPassword('hunter2hunter2');
  assert.equal(await users.verifyPassword('hunter2hunter2', hash), true);
  assert.equal(await users.verifyPassword('hunter3hunter3', hash), false);
  assert.equal(await users.verifyPassword('hunter2hunter2', 'garbage'), false);
  assert.equal(await users.verifyPassword('hunter2hunter2', ''), false);
});

test('verifyLogin succeeds, fails, and flags disabled accounts', async () => {
  const db = createDb();
  const created = await users.createUser(db, editor);
  assert.equal((await users.verifyLogin(db, 'nobody', 'whatever-password')).error, 'invalid');
  assert.equal((await users.verifyLogin(db, 'editor', 'wrong-password')).error, 'invalid');
  const ok = await users.verifyLogin(db, 'EDITOR', 'editor-password-1');
  assert.equal(ok.user.id, created.id);
  assert.ok(ok.user.last_login_at, 'last login recorded');
  users.setDisabled(db, created.id, true);
  assert.equal((await users.verifyLogin(db, 'editor', 'editor-password-1')).error, 'disabled');
});

test('last enabled admin cannot be demoted, disabled or deleted', async () => {
  const db = createDb();
  const root = await users.createUser(db, admin);
  const other = await users.createUser(db, editor);
  assert.throws(() => users.setRole(db, root.id, 'viewer'), (err) => err.code === 'LAST_ADMIN');
  assert.throws(() => users.setDisabled(db, root.id, true), (err) => err.code === 'LAST_ADMIN');
  assert.throws(() => users.deleteUser(db, root.id), (err) => err.code === 'LAST_ADMIN');
  // Not an admin: fine.
  users.setDisabled(db, other.id, true);
  assert.equal(users.getUserById(db, other.id).disabled, 1);
  // With a second admin, the first can be demoted.
  await users.createUser(db, { ...admin, username: 'admin2' });
  users.setRole(db, root.id, 'viewer');
  assert.equal(users.getUserById(db, root.id).role, 'viewer');
});

test('sessions are hashed, slide on use, expire, and are revoked with the user', async () => {
  const db = createDb();
  const user = await users.createUser(db, editor);
  const { token, tokenHash } = users.createSession(db, user.id, { ip: '10.0.0.5', userAgent: 'test' });
  assert.ok(token.length >= 40);
  const stored = db.prepare('SELECT * FROM sessions').get();
  assert.equal(stored.token_hash, users.hashToken(token));
  assert.equal(stored.token_hash, tokenHash);
  assert.notEqual(stored.token_hash, token, 'raw token is never stored');

  const found = users.findSession(db, token);
  assert.equal(found.user.id, user.id);

  // Sliding window: an old last_seen pushes expiry forward.
  const past = Date.now() - 2 * users.SESSION_TTL_MS;
  db.prepare('UPDATE sessions SET last_seen_at = ?, expires_at = ?').run(past, past + users.SESSION_TTL_MS);
  assert.equal(users.findSession(db, token), null, 'expired session is rejected and purged');
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM sessions').get().c, 0);

  const second = users.createSession(db, user.id).token;
  // Close to expiry, but last seen over an hour ago: using it slides the window forward.
  const staleSeen = Date.now() - 2 * 60 * 60 * 1000;
  db.prepare('UPDATE sessions SET last_seen_at = ?, expires_at = ?').run(staleSeen, Date.now() + 60 * 1000);
  const touched = users.findSession(db, second);
  assert.ok(touched, 'still valid before expiry');
  assert.ok(touched.session.expires_at > Date.now() + users.SESSION_TTL_MS - 60 * 1000, 'expiry extended on use');

  assert.equal(users.deleteSession(db, users.hashToken(second)), true);
  assert.equal(users.deleteSession(db, users.hashToken(second)), false);
  assert.equal(users.findSession(db, second), null);

  const third = users.createSession(db, user.id).token;
  users.setDisabled(db, user.id, true);
  assert.equal(users.findSession(db, third), null, 'disabling the user kills sessions');
});

test('revocation events fire for logout, password, role, disable and delete', async () => {
  const db = createDb();
  const user = await users.createUser(db, editor);
  const events = [];
  users.onRevocation((event) => events.push(event));

  const a = users.createSession(db, user.id);
  users.deleteSession(db, a.tokenHash);
  assert.deepEqual(events.pop(), { reason: 'logout', userId: user.id, sessionHash: a.tokenHash, exceptTokenHash: null });

  const keep = users.createSession(db, user.id);
  users.createSession(db, user.id);
  await users.setPassword(db, user.id, 'new-password-123', keep.tokenHash);
  assert.deepEqual(events.pop(), { reason: 'password', userId: user.id, sessionHash: null, exceptTokenHash: keep.tokenHash });
  assert.ok(users.findSession(db, keep.token), 'the current session survives a password change');

  users.setRole(db, user.id, 'viewer');
  assert.equal(events.pop().reason, 'role');
  assert.equal(users.findSession(db, keep.token), null);

  const again = users.createSession(db, user.id);
  users.setDisabled(db, user.id, true);
  assert.equal(events.pop().reason, 'disabled');
  assert.equal(users.findSession(db, again.token), null);

  users.setDisabled(db, user.id, false);
  users.deleteUser(db, user.id);
  assert.equal(events.pop().reason, 'deleted');
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM sessions WHERE user_id = ?').get(user.id).c, 0);
});

test('API tokens are shown once, looked up by hash, scoped and revocable', async () => {
  const db = createDb();
  const user = await users.createUser(db, editor);
  assert.throws(() => users.createApiToken(db, user.id, { scope: 'shell' }), (err) => err.code === 'INVALID_SCOPE');
  const { token, record } = users.createApiToken(db, user.id, { name: 'Claude', scope: 'mcp' });
  assert.ok(token.length >= 40);
  assert.equal(record.scope, 'mcp');
  assert.equal(record.prefix, `pv_m_${token.slice(0, 6)}`);
  assert.equal('token_hash' in record, false);

  const found = users.findApiToken(db, token);
  assert.equal(found.user.id, user.id);
  assert.equal(found.token.scope, 'mcp');
  assert.equal(users.findApiToken(db, 'pv_bogus'), null);
  assert.equal(users.findApiToken(db, null), null);
  assert.ok(users.listApiTokens(db)[0].lastUsedAt, 'last use recorded');

  users.revokeApiToken(db, record.id);
  assert.equal(users.findApiToken(db, token), null, 'revoked token is rejected');
  assert.ok(users.listApiTokens(db)[0].revokedAt);

  const download = users.createApiToken(db, user.id, { scope: 'download' }).token;
  users.setDisabled(db, user.id, true);
  assert.equal(users.findApiToken(db, download), null, 'disabled user invalidates tokens');
  assert.equal(users.revokeApiToken(db, 999999), null);
});

test('deleting a user cascades sessions and tokens', async () => {
  const db = createDb();
  await users.createUser(db, admin);
  const user = await users.createUser(db, editor);
  users.createSession(db, user.id);
  users.createApiToken(db, user.id, { scope: 'mcp' });
  users.deleteUser(db, user.id);
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM sessions').get().c, 0);
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM api_tokens').get().c, 0);
  assert.equal(users.countEnabledAdmins(db), 1);
  assert.equal(users.countUsers(db), 1);
});
