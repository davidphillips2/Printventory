'use strict';

/**
 * Authentication for Server Mode: cookie sessions for browsers, bearer tokens for
 * MCP clients and the slicer helper, plus the /api/auth endpoints and the
 * first-run admin bootstrap. Enforced only on the public (`!localhostOnly`)
 * listener; desktop and localhost listeners never mount this.
 */

const express = require('express');
const crypto = require('crypto');
const users = require('./users');
const permissions = require('./permissions');

const SESSION_COOKIE = 'pv_session';
const SESSION_COOKIE_MAX_AGE = Math.floor(users.SESSION_TTL_MS / 1000);
const BEARER_RE = /^Bearer\s+(.+)$/i;

const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_FAILURES_PER_ACCOUNT = 5;
const MAX_FAILURES_PER_IP = 20;

const SETUP_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const SETUP_SETTING_KEY = 'authSetupCodeHash';

// Static files the login page may load before there is a session.
const PUBLIC_EXACT = /^\/(?:login(?:\.html)?|login\.js|styles\.css|toast\.css|toast\.js|sw\.js|favicon\.ico|manifest\.json|manifest\.webmanifest)$/;
const PUBLIC_ASSET = /\.(?:png|jpe?g|gif|svg|ico|webp|wasm|woff2?|ttf|otf|eot|mp4|webm)$/i;

/** Bearer tokens are scoped: each scope only opens the routes it was minted for. */
const SCOPE_ROUTES = {
  mcp: (req) => /^\/mcp(?:\/|$)/.test(req.path),
  download: (req) => (req.method === 'GET' || req.method === 'HEAD') && /^\/api\/(?:download|file)\//.test(req.path)
};

function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    const name = part.slice(0, index).trim();
    if (!name || name in out) continue;
    let value = part.slice(index + 1).trim();
    try { value = decodeURIComponent(value); } catch (_) { /* keep raw */ }
    out[name] = value;
  }
  return out;
}

function parseBearer(req) {
  const header = req.headers && req.headers.authorization;
  const match = BEARER_RE.exec(String(header || ''));
  return match ? match[1].trim() : null;
}

function isHttps(req) {
  if (req.secure) return true;
  const forwarded = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  return forwarded === 'https';
}

function requestHost(req) {
  const forwarded = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
  return (forwarded || req.headers.host || '').toLowerCase();
}

/** True when the request carries no Origin or one that matches the server's own host. */
function isSameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    return new URL(origin).host.toLowerCase() === requestHost(req);
  } catch (_) {
    return false;
  }
}

function clientIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return forwarded || (req.socket && req.socket.remoteAddress) || '';
}

function sessionCookieHeader(req, token, maxAge) {
  const parts = [`${SESSION_COOKIE}=${encodeURIComponent(token)}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAge}`];
  if (isHttps(req)) parts.push('Secure');
  return parts.join('; ');
}

function clearedCookieHeader(req) {
  const parts = [`${SESSION_COOKIE}=`, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (isHttps(req)) parts.push('Secure');
  return parts.join('; ');
}

function isPublicRequest(req) {
  const pathname = req.path || '/';
  // API and MCP paths are never static assets: only the three auth entry points are open.
  if (/^\/(?:api|mcp)(?:\/|$)/.test(pathname)) {
    return /^\/api\/auth\/(?:status|setup|login)$/.test(pathname);
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') return false;
  if (PUBLIC_EXACT.test(pathname)) return true;
  if (PUBLIC_ASSET.test(pathname)) return true;
  return /^\/\.well-known\//.test(pathname);
}

function wantsHtml(req) {
  return (req.method === 'GET' || req.method === 'HEAD') && String(req.headers.accept || '').includes('text/html');
}

function generateSetupCode() {
  const bytes = crypto.randomBytes(12);
  let code = '';
  for (let i = 0; i < 12; i++) code += SETUP_ALPHABET[bytes[i] % SETUP_ALPHABET.length];
  return `${code.slice(0, 4)}-${code.slice(4, 8)}-${code.slice(8, 12)}`;
}

function normalizeSetupCode(code) {
  return String(code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

/**
 * Build the Server Mode auth stack.
 *
 * @param db              better-sqlite3 database (users.ensureSchema must have run)
 * @param getSetting      (key) => string | null   — settings-table read
 * @param setSetting      (key, value) => void      — settings-table write
 * @param log             optional logger { log, warn, error }
 */
function createAuth({ db, getSetting, setSetting, log = console }) {
  const failures = new Map(); // key -> { count, firstAt }

  function isSetupRequired() {
    return users.countUsers(db) === 0;
  }

  function setupCodeHash() {
    const value = getSetting(SETUP_SETTING_KEY);
    return value ? String(value) : null;
  }

  function throttleKey(ip, username) {
    return `${ip}|${String(username || '').toLowerCase()}`;
  }

  function pruneThrottle(now) {
    for (const [key, entry] of failures) {
      if (now - entry.firstAt > LOGIN_WINDOW_MS) failures.delete(key);
    }
  }

  function loginAllowed(ip, username) {
    const now = Date.now();
    pruneThrottle(now);
    const byAccount = failures.get(throttleKey(ip, username));
    const byIp = failures.get(`${ip}|*`);
    if (byAccount && byAccount.count >= MAX_FAILURES_PER_ACCOUNT) return false;
    if (byIp && byIp.count >= MAX_FAILURES_PER_IP) return false;
    return true;
  }

  function recordLoginFailure(ip, username) {
    const now = Date.now();
    for (const key of [throttleKey(ip, username), `${ip}|*`]) {
      const entry = failures.get(key);
      if (entry && now - entry.firstAt <= LOGIN_WINDOW_MS) {
        entry.count += 1;
      } else {
        failures.set(key, { count: 1, firstAt: now });
      }
    }
  }

  function clearLoginFailures(ip, username) {
    failures.delete(throttleKey(ip, username));
  }

  /** Resolve the request's cookie session or bearer token to a principal, or null. */
  function resolvePrincipal(req) {
    const bearer = parseBearer(req);
    if (bearer) {
      const found = users.findApiToken(db, bearer);
      if (!found) return null;
      return {
        userId: found.user.id,
        username: found.user.username,
        role: found.user.role,
        sessionId: null,
        tokenHash: found.token.token_hash,
        scopes: [found.token.scope],
        via: 'token'
      };
    }
    const token = parseCookies(req.headers.cookie)[SESSION_COOKIE];
    const found = token ? users.findSession(db, token) : null;
    if (!found) return null;
    return {
      userId: found.user.id,
      username: found.user.username,
      role: found.user.role,
      sessionId: found.session.token_hash,
      sessionExpiresAt: found.session.expires_at,
      scopes: null,
      via: 'session'
    };
  }

  function unauthorized(req, res) {
    if (wantsHtml(req) && !/^\/(?:api|mcp)(?:\/|$)/.test(req.path || '/')) {
      const suffix = isSetupRequired() ? '/login?setup=1' : '/login';
      res.redirect(302, suffix);
      return;
    }
    res.status(401).json({ error: 'Not authenticated', code: 'UNAUTHENTICATED' });
  }

  function middleware(req, res, next) {
    req.auth = resolvePrincipal(req);
    if (isPublicRequest(req)) {
      if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS' && !isSameOrigin(req)) {
        return res.status(403).json({ error: 'Cross-origin request refused', code: 'CSRF' });
      }
      return next();
    }
    if (!req.auth) return unauthorized(req, res);
    if (req.auth.scopes && !req.auth.scopes.some((scope) => SCOPE_ROUTES[scope] && SCOPE_ROUTES[scope](req))) {
      return res.status(403).json({ error: 'This token cannot access that resource', code: 'FORBIDDEN' });
    }
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS' && !isSameOrigin(req)) {
      return res.status(403).json({ error: 'Cross-origin request refused', code: 'CSRF' });
    }
    next();
  }

  function publicMe(principal) {
    const user = users.getUserById(db, principal.userId);
    return {
      mode: 'server',
      authenticated: true,
      user: user ? users.publicUser(user) : null,
      role: user ? user.role : principal.role,
      via: principal.via
    };
  }

  function startSession(req, res, user) {
    const { token } = users.createSession(db, user.id, { ip: clientIp(req), userAgent: req.headers['user-agent'] });
    res.setHeader('Set-Cookie', sessionCookieHeader(req, token, SESSION_COOKIE_MAX_AGE));
    return publicMe({ userId: user.id, role: user.role, via: 'session' });
  }

  const router = express.Router();
  router.use(express.json({ limit: '2kb' }));

  router.get('/status', (req, res) => {
    res.json({
      mode: 'server',
      setupRequired: isSetupRequired(),
      authenticated: !!req.auth,
      user: req.auth && req.auth.via === 'session' ? publicMe(req.auth).user : null
    });
  });

  router.post('/setup', async (req, res, next) => {
    try {
      if (!isSetupRequired()) return res.status(409).json({ error: 'Setup is already complete.', code: 'ALREADY_SETUP' });
      const expected = setupCodeHash();
      const given = normalizeSetupCode(req.body && req.body.setupCode);
      if (!expected || !given || sha256(given) !== expected) {
        return res.status(403).json({ error: 'The setup code does not match. Find it in the server log.', code: 'INVALID_SETUP_CODE' });
      }
      const user = await users.createUser(db, { username: req.body.username, password: req.body.password, role: 'admin' });
      setSetting(SETUP_SETTING_KEY, '');
      res.status(201).json(startSession(req, res, user));
    } catch (err) {
      next(err);
    }
  });

  router.post('/login', async (req, res, next) => {
    try {
      const { username, password } = req.body || {};
      const ip = clientIp(req);
      if (!loginAllowed(ip, username)) {
        const retryAfter = Math.ceil(LOGIN_WINDOW_MS / 1000);
        res.setHeader('Retry-After', String(retryAfter));
        return res.status(429).json({ error: 'Too many failed sign-ins. Try again later.', code: 'LOCKED_OUT', retryAfter });
      }
      const result = await users.verifyLogin(db, username, password);
      if (result.error) {
        recordLoginFailure(ip, username);
        log.warn(`[Auth] Failed sign-in for '${username}' from ${ip} (${result.error})`);
        const message = result.error === 'disabled' ? 'This account is disabled.' : 'Invalid username or password.';
        return res.status(401).json({ error: message, code: 'INVALID_LOGIN' });
      }
      clearLoginFailures(ip, username);
      log.log(`[Auth] '${result.user.username}' signed in from ${ip}`);
      res.json(startSession(req, res, result.user));
    } catch (err) {
      next(err);
    }
  });

  router.post('/logout', (req, res) => {
    if (req.auth && req.auth.sessionId) users.deleteSession(db, req.auth.sessionId);
    res.setHeader('Set-Cookie', clearedCookieHeader(req));
    res.json({ ok: true });
  });

  router.get('/me', (req, res) => {
    // Only cookie sessions may use /me: bearer tokens never reach the browser bridge.
    if (!req.auth || req.auth.via !== 'session') return res.status(401).json({ error: 'Not authenticated', code: 'UNAUTHENTICATED' });
    res.json(publicMe(req.auth));
  });

  router.post('/password', async (req, res, next) => {
    try {
      if (!req.auth || req.auth.via !== 'session') return res.status(401).json({ error: 'Not authenticated', code: 'UNAUTHENTICATED' });
      const user = users.getUserById(db, req.auth.userId);
      if (!user) return res.status(401).json({ error: 'Not authenticated', code: 'UNAUTHENTICATED' });
      const { currentPassword, newPassword } = req.body || {};
      if (!await users.verifyPassword(String(currentPassword || ''), user.password_hash)) {
        return res.status(403).json({ error: 'Current password is incorrect.', code: 'INVALID_PASSWORD' });
      }
      await users.setPassword(db, user.id, newPassword, req.auth.sessionId);
      log.log(`[Auth] '${user.username}' changed their password`);
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  // Bearer tokens can't drive the browser bridge, so the auth endpoints only accept sessions.
  router.use((req, res) => {
    if (!req.auth || req.auth.via !== 'session') return res.status(401).json({ error: 'Not authenticated', code: 'UNAUTHENTICATED' });
    return res.status(404).json({ error: 'Not found' });
  });

  /**
   * Decide what to do when no user exists yet. Seeds the first admin from
   * PRINTVENTORY_ADMIN_USER / PRINTVENTORY_ADMIN_PASSWORD when both are set;
   * otherwise issues a setup code that must be typed into /login?setup=1.
   */
  async function bootstrapAdmin(env = process.env) {
    if (!isSetupRequired()) return { setupRequired: false, seeded: false };
    const username = env.PRINTVENTORY_ADMIN_USER;
    const password = env.PRINTVENTORY_ADMIN_PASSWORD;
    if (username && password) {
      try {
        await users.createUser(db, { username, password, role: 'admin' });
        setSetting(SETUP_SETTING_KEY, '');
        log.log(`[Auth] Seeded first admin '${username}' from PRINTVENTORY_ADMIN_USER`);
        return { setupRequired: false, seeded: true, username };
      } catch (err) {
        log.error(`[Auth] Could not seed admin from environment: ${err.message}`);
      }
    }
    let codeHash = setupCodeHash();
    let setupCode = null;
    if (!codeHash) {
      setupCode = generateSetupCode();
      codeHash = sha256(normalizeSetupCode(setupCode));
      setSetting(SETUP_SETTING_KEY, codeHash);
    }
    return { setupRequired: true, seeded: false, setupCode };
  }

  return { middleware, router, bootstrapAdmin, isSetupRequired, resolvePrincipal, publicMe };
}

module.exports = {
  SESSION_COOKIE,
  createAuth,
  parseCookies,
  parseBearer,
  isSameOrigin,
  clientIp,
  isPublicRequest,
  generateSetupCode,
  normalizeSetupCode,
  sha256
};
