'use strict';

/**
 * Users, login sessions and API tokens for Server Mode.
 *
 * Passwords are hashed with Node's built-in scrypt. Session and API tokens are
 * random values of which only a SHA-256 hash is stored, so a database leak does
 * not expose usable credentials.
 */

const crypto = require('crypto');
const { EventEmitter } = require('events');

const ROLES = ['viewer', 'editor', 'admin'];
const TOKEN_SCOPES = ['mcp', 'download'];

// OWASP-recommended scrypt cost. maxmem must exceed Node's 32 MiB default for N=2^15, r=8.
const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const SCRYPT_KEY_LENGTH = 64;

const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // sliding: 7 days of inactivity
const SESSION_TOUCH_INTERVAL_MS = 60 * 60 * 1000; // persist last_seen at most hourly
const TOKEN_BYTES = 32;

const USERNAME_RE = /^[A-Za-z0-9_.-]{3,32}$/;
const PASSWORD_MIN_LENGTH = 8;
const PASSWORD_MAX_LENGTH = 200;

class UserError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'UserError';
    this.code = code || 'INVALID';
  }
}

// Emitted whenever sessions stop being valid, so live WebSocket connections can be closed.
// Event: { reason: 'logout'|'password'|'role'|'disabled'|'deleted', userId,
//          sessionHash: single session, or null for every session of the user,
//          exceptTokenHash: session to keep when sessionHash is null }
const revocations = new EventEmitter();

function onRevocation(listener) {
  revocations.on('revocation', listener);
}

function emitRevocation(reason, userId, { sessionHash, exceptTokenHash } = {}) {
  revocations.emit('revocation', {
    reason,
    userId,
    sessionHash: sessionHash || null,
    exceptTokenHash: exceptTokenHash || null
  });
}

function ensureSchema(db) {
  db.prepare(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      display_name TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('viewer', 'editor', 'admin')),
      disabled INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      last_login_at INTEGER
    )
  `).run();
  db.prepare(`
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      last_seen_at INTEGER NOT NULL,
      ip TEXT NOT NULL DEFAULT '',
      user_agent TEXT NOT NULL DEFAULT ''
    )
  `).run();
  db.prepare('CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)').run();
  db.prepare(`
    CREATE TABLE IF NOT EXISTS api_tokens (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      prefix TEXT NOT NULL,
      scope TEXT NOT NULL CHECK (scope IN ('mcp', 'download')),
      created_at INTEGER NOT NULL,
      last_used_at INTEGER,
      revoked_at INTEGER
    )
  `).run();
  db.prepare('CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id)').run();
}

function validateUsername(username) {
  const value = String(username == null ? '' : username).trim();
  if (!USERNAME_RE.test(value)) {
    throw new UserError('Username must be 3-32 characters: letters, numbers, dot, underscore or dash.', 'INVALID_USERNAME');
  }
  return value;
}

function validatePassword(password) {
  if (typeof password !== 'string' || password.length < PASSWORD_MIN_LENGTH || password.length > PASSWORD_MAX_LENGTH) {
    throw new UserError(`Password must be between ${PASSWORD_MIN_LENGTH} and ${PASSWORD_MAX_LENGTH} characters.`, 'INVALID_PASSWORD');
  }
  return password;
}

function validateRole(role) {
  if (!ROLES.includes(role)) {
    throw new UserError('Role must be viewer, editor or admin.', 'INVALID_ROLE');
  }
  return role;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const { N, r, p, maxmem } = SCRYPT_PARAMS;
  return new Promise((resolve, reject) => {
    crypto.scrypt(password.normalize('NFKC'), salt, SCRYPT_KEY_LENGTH, { N, r, p, maxmem }, (err, derived) => {
      if (err) return reject(err);
      resolve(`scrypt$${N}$${r}$${p}$${salt.toString('base64')}$${derived.toString('base64')}`);
    });
  });
}

function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return Promise.resolve(false);
  const [, n, r, p, saltB64, hashB64] = parts;
  let salt;
  let expected;
  try {
    salt = Buffer.from(saltB64, 'base64');
    expected = Buffer.from(hashB64, 'base64');
  } catch (_) {
    return Promise.resolve(false);
  }
  if (!salt.length || !expected.length) return Promise.resolve(false);
  return new Promise((resolve) => {
    crypto.scrypt(String(password).normalize('NFKC'), salt, expected.length, { N: Number(n), r: Number(r), p: Number(p), maxmem: SCRYPT_PARAMS.maxmem }, (err, derived) => {
      if (err) return resolve(false);
      resolve(derived.length === expected.length && crypto.timingSafeEqual(derived, expected));
    });
  });
}

// Hash of a random throwaway password: verified for unknown usernames so a
// failed login takes the same time whether or not the account exists.
let dummyHashPromise = null;
function getDummyHash() {
  if (!dummyHashPromise) {
    dummyHashPromise = hashPassword(crypto.randomBytes(24).toString('hex')).catch(() => null);
  }
  return dummyHashPromise;
}

function now() {
  return Date.now();
}

function toIso(ms) {
  return ms ? new Date(ms).toISOString() : null;
}

function publicUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name || '',
    role: row.role,
    disabled: !!row.disabled,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
    lastLoginAt: toIso(row.last_login_at)
  };
}

function getUserById(db, id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id) || null;
}

function getUserByUsername(db, username) {
  return db.prepare('SELECT * FROM users WHERE username = ?').get(String(username || '')) || null;
}

function countUsers(db) {
  return db.prepare('SELECT COUNT(*) AS count FROM users').get().count;
}

function countEnabledAdmins(db, excludeId) {
  if (excludeId == null) {
    return db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin' AND disabled = 0").get().count;
  }
  return db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?").get(excludeId).count;
}

async function createUser(db, { username, password, role, displayName }) {
  const name = validateUsername(username);
  const pwd = validatePassword(password);
  const validRole = validateRole(role);
  const display = String(displayName == null ? '' : displayName).trim().slice(0, 64);
  if (getUserByUsername(db, name)) {
    throw new UserError('That username is already taken.', 'DUPLICATE_USERNAME');
  }
  const passwordHash = await hashPassword(pwd);
  {
    const ts = now();
    const info = db.prepare(`
      INSERT INTO users (username, display_name, password_hash, role, disabled, created_at, updated_at)
      VALUES (?, ?, ?, ?, 0, ?, ?)
    `).run(name, display, passwordHash, validRole, ts, ts);
    return publicUser(getUserById(db, info.lastInsertRowid));
  }
}

function listUsers(db) {
  return db.prepare('SELECT * FROM users ORDER BY username COLLATE NOCASE').all().map(publicUser);
}

function deleteSessionsForUser(db, userId, exceptTokenHash, reason) {
  if (exceptTokenHash) {
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').run(userId, exceptTokenHash);
  } else {
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
  }
  emitRevocation(reason || 'logout', userId, { exceptTokenHash });
}

function setRole(db, id, role) {
  const validRole = validateRole(role);
  const user = getUserById(db, id);
  if (!user) throw new UserError('User not found.', 'NOT_FOUND');
  if (user.role === validRole) return publicUser(user);
  if (user.role === 'admin' && countEnabledAdmins(db, id) === 0) {
    throw new UserError('Cannot change the role of the last enabled admin.', 'LAST_ADMIN');
  }
  db.prepare('UPDATE users SET role = ?, updated_at = ? WHERE id = ?').run(validRole, now(), id);
  // Role changes apply to live connections on next login rather than silently keeping old rights.
  deleteSessionsForUser(db, id, null, 'role');
  return publicUser(getUserById(db, id));
}

function setDisabled(db, id, disabled) {
  const value = disabled ? 1 : 0;
  const user = getUserById(db, id);
  if (!user) throw new UserError('User not found.', 'NOT_FOUND');
  if (user.disabled === value) return publicUser(user);
  if (value && user.role === 'admin' && countEnabledAdmins(db, id) === 0) {
    throw new UserError('Cannot disable the last enabled admin.', 'LAST_ADMIN');
  }
  db.prepare('UPDATE users SET disabled = ?, updated_at = ? WHERE id = ?').run(value, now(), id);
  if (value) deleteSessionsForUser(db, id, null, 'disabled');
  return publicUser(getUserById(db, id));
}

function setDisplayName(db, id, displayName) {
  const user = getUserById(db, id);
  if (!user) throw new UserError('User not found.', 'NOT_FOUND');
  db.prepare('UPDATE users SET display_name = ?, updated_at = ? WHERE id = ?')
    .run(String(displayName == null ? '' : displayName).trim().slice(0, 64), now(), id);
  return publicUser(getUserById(db, id));
}

/**
 * Change a password. `keepTokenHash` keeps that one session (the user's own);
 * every other session for the user is revoked.
 */
async function setPassword(db, id, password, keepTokenHash) {
  const user = getUserById(db, id);
  if (!user) throw new UserError('User not found.', 'NOT_FOUND');
  const pwd = validatePassword(password);
  const passwordHash = await hashPassword(pwd);
  db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?').run(passwordHash, now(), id);
  deleteSessionsForUser(db, id, keepTokenHash || null, 'password');
  return publicUser(getUserById(db, id));
}

function deleteUser(db, id) {
  const user = getUserById(db, id);
  if (!user) throw new UserError('User not found.', 'NOT_FOUND');
  if (user.role === 'admin' && user.disabled === 0 && countEnabledAdmins(db, id) === 0) {
    throw new UserError('Cannot delete the last enabled admin.', 'LAST_ADMIN');
  }
  deleteSessionsForUser(db, id, null, 'deleted');
  db.prepare('DELETE FROM users WHERE id = ?').run(id);
  return publicUser(user);
}

/**
 * Verify a login. Resolves to { user } on success or { error: 'invalid' | 'disabled' }.
 * Unknown usernames still run a password hash so response time does not reveal valid accounts.
 */
async function verifyLogin(db, username, password) {
  const user = getUserByUsername(db, username);
  if (!user) {
    const dummy = await getDummyHash();
    if (dummy) await verifyPassword(String(password || ''), dummy);
    return { error: 'invalid' };
  }
  const ok = await verifyPassword(String(password || ''), user.password_hash);
  if (!ok) return { error: 'invalid' };
  if (user.disabled) return { error: 'disabled' };
  db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(now(), user.id);
  return { user: getUserById(db, user.id) };
}

function randomToken() {
  return crypto.randomBytes(TOKEN_BYTES).toString('base64url');
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function createSession(db, userId, { ip, userAgent } = {}) {
  const token = randomToken();
  const ts = now();
  db.prepare(`
    INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen_at, ip, user_agent)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(hashToken(token), userId, ts, ts + SESSION_TTL_MS, ts,
    String(ip || '').slice(0, 64), String(userAgent || '').slice(0, 256));
  return { token, tokenHash: hashToken(token), expiresAt: new Date(ts + SESSION_TTL_MS).toISOString() };
}

/**
 * Resolve a raw session token to { session, user }. Extends the expiry on use
 * (sliding window) and returns null for unknown, expired or disabled sessions.
 */
function findSession(db, token) {
  if (!token) return null;
  const tokenHash = hashToken(token);
  const session = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(tokenHash);
  if (!session) return null;
  const ts = now();
  if (session.expires_at <= ts) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }
  const user = getUserById(db, session.user_id);
  if (!user || user.disabled) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }
  if (ts - session.last_seen_at >= SESSION_TOUCH_INTERVAL_MS) {
    const expiresAt = ts + SESSION_TTL_MS;
    db.prepare('UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ?').run(ts, expiresAt, tokenHash);
    session.last_seen_at = ts;
    session.expires_at = expiresAt;
  }
  return { session, user };
}

function deleteSession(db, tokenHash) {
  const session = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(tokenHash);
  if (!session) return false;
  db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
  emitRevocation('logout', session.user_id, { sessionHash: tokenHash });
  return true;
}

function purgeExpiredSessions(db) {
  return db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now()).changes;
}

function publicToken(row) {
  if (!row) return null;
  return {
    id: row.id,
    userId: row.user_id,
    username: row.username || undefined,
    name: row.name,
    prefix: row.prefix,
    scope: row.scope,
    createdAt: toIso(row.created_at),
    lastUsedAt: toIso(row.last_used_at),
    revokedAt: toIso(row.revoked_at)
  };
}

function createApiToken(db, userId, { name, scope } = {}) {
  if (!TOKEN_SCOPES.includes(scope)) {
    throw new UserError('Token scope must be mcp or download.', 'INVALID_SCOPE');
  }
  if (!getUserById(db, userId)) throw new UserError('User not found.', 'NOT_FOUND');
  const token = randomToken();
  const prefix = `pv_${scope.slice(0, 1)}_${token.slice(0, 6)}`;
  const info = db.prepare(`
    INSERT INTO api_tokens (user_id, name, token_hash, prefix, scope, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(userId, String(name == null ? scope : name).trim().slice(0, 64) || scope, hashToken(token), prefix, scope, now());
  return { token, record: publicToken(db.prepare('SELECT * FROM api_tokens WHERE id = ?').get(info.lastInsertRowid)) };
}

/** Resolve a raw API token to { token, user }, or null when unknown, revoked or disabled. */
function findApiToken(db, rawToken) {
  if (!rawToken) return null;
  const row = db.prepare('SELECT * FROM api_tokens WHERE token_hash = ?').get(hashToken(rawToken));
  if (!row || row.revoked_at) return null;
  const user = getUserById(db, row.user_id);
  if (!user || user.disabled) return null;
  db.prepare('UPDATE api_tokens SET last_used_at = ? WHERE id = ?').run(now(), row.id);
  return { token: row, user };
}

function revokeApiToken(db, id, userId) {
  const row = db.prepare('SELECT * FROM api_tokens WHERE id = ?').get(id);
  if (!row || (userId != null && row.user_id !== userId)) return null;
  if (!row.revoked_at) {
    db.prepare('UPDATE api_tokens SET revoked_at = ? WHERE id = ?').run(now(), id);
  }
  return publicToken({ ...row, revoked_at: row.revoked_at || now() });
}

function listApiTokens(db, userId) {
  const rows = userId == null
    ? db.prepare('SELECT t.*, u.username FROM api_tokens t LEFT JOIN users u ON u.id = t.user_id ORDER BY t.created_at DESC').all()
    : db.prepare('SELECT t.*, u.username FROM api_tokens t LEFT JOIN users u ON u.id = t.user_id WHERE t.user_id = ? ORDER BY t.created_at DESC').all(userId);
  return rows.map(publicToken);
}

module.exports = {
  ROLES,
  TOKEN_SCOPES,
  SESSION_TTL_MS,
  UserError,
  onRevocation,
  ensureSchema,
  validateUsername,
  validatePassword,
  validateRole,
  hashPassword,
  verifyPassword,
  createUser,
  listUsers,
  getUserById,
  getUserByUsername,
  publicUser,
  setRole,
  setDisabled,
  setDisplayName,
  setPassword,
  deleteUser,
  countUsers,
  countEnabledAdmins,
  verifyLogin,
  createSession,
  hashToken,
  findSession,
  deleteSession,
  deleteSessionsForUser,
  purgeExpiredSessions,
  createApiToken,
  findApiToken,
  revokeApiToken,
  listApiTokens
};
