#!/usr/bin/env node
'use strict';

const assert = require('assert');
const path = require('path');
const JSZip = require('jszip');
const bundle = require('./install-bundle');

async function test(name, fn) {
  try {
    await fn();
    console.log('ok ' + name);
  } catch (err) {
    console.error('FAIL ' + name + ':', err.message);
    process.exitCode = 1;
  }
}

async function main() {
  await test('origin keeps the host and drops a path', () => {
    assert.strictEqual(bundle.safePublicOrigin('https://nas.local:8443/library'), 'https://nas.local:8443');
  });

  await test('origin rejects anything that is not http(s)', () => {
  assert.throws(() => bundle.safePublicOrigin('file:///tmp/evil'), /http or https/);
});

  await test('request host is the server the bundle connects to', () => {
  const origin = bundle.originFromRequest({
    protocol: 'http',
    get(name) {
      if (name === 'host') return '192.168.1.20:5000';
      return '';
    }
  });
  assert.strictEqual(origin, 'http://192.168.1.20:5000');
});

  await test('forwarded https host is used when a proxy terminates TLS', () => {
  const origin = bundle.originFromRequest({
    protocol: 'http',
    get(name) {
      if (name === 'x-forwarded-proto') return 'https';
      if (name === 'x-forwarded-host') return 'printventory.home:8443';
      if (name === 'host') return '127.0.0.1:5000';
      return '';
    }
  });
  assert.strictEqual(origin, 'https://printventory.home:8443');
});

  await test('zip is stamped with this server and the installer files', async () => {
  const appDir = path.join(__dirname, '..');
  const bytes = await bundle.buildHelperBundle({
    appDir,
    origin: 'http://nas.local:5000',
    insecure: true
  });
  const zip = await JSZip.loadAsync(bytes);
  const config = JSON.parse(await zip.file('helper-config.json').async('string'));
  assert.deepStrictEqual(config.origins, ['http://nas.local:5000']);
  assert.strictEqual(config.tlsInsecure, true);
  assert.ok(zip.file('printventory-helper.js'));
  assert.ok(zip.file('slicer-protocol.js'));
  assert.ok(zip.file('slicer-launch.js'));
  assert.ok(zip.file('install.cmd'));
  assert.ok(zip.file('install.command'));
  const readme = await zip.file('INSTALL.txt').async('string');
  assert.ok(readme.includes('http://nas.local:5000'));
  const cmd = await zip.file('install.cmd').async('string');
  assert.ok(cmd.includes('install --from-bundle'));
  assert.ok(cmd.includes('https://nodejs.org/dist/latest-lts/'));
  assert.ok(!cmd.includes('nas.local'));
  const sh = await zip.file('install.sh').async('string');
  assert.ok(sh.includes('https://nodejs.org/dist/latest-lts/'));
  assert.ok(sh.includes('darwin-arm64'));
  assert.ok(sh.includes('linux-x64'));
  assert.strictEqual('token' in config, false, 'desktop bundle carries no token');
  assert.ok(!readme.includes('access token'));
  });

  await test('bundle embeds a download token when the server mints one', async () => {
    const appDir = path.join(__dirname, '..');
    const bytes = await bundle.buildHelperBundle({ appDir, origin: 'http://nas.local:5000', insecure: false, token: 'pv_d_secret' });
    const zip = await JSZip.loadAsync(bytes);
    const config = JSON.parse(await zip.file('helper-config.json').async('string'));
    assert.strictEqual(config.token, 'pv_d_secret');
    assert.deepStrictEqual(config.origins, ['http://nas.local:5000']);
    const readme = await zip.file('INSTALL.txt').async('string');
    assert.ok(readme.includes('access token'));
  });

  await test('route mints a token for a signed-in session only', async () => {
    let route = null;
    const minted = [];
    bundle.registerHelperBundleRoute({ get: (p, h) => { route = h; } }, path.join(__dirname, '..'), {
      mintDownloadToken: async (req) => { minted.push(req.auth.userId); return 'pv_d_' + req.auth.userId; }
    });
    const res = () => {
      const r = { statusCode: 200, body: null, headers: {} };
      r.status = (c) => { r.statusCode = c; return r; };
      r.type = () => r;
      r.send = (b) => { r.body = b; return r; };
      r.setHeader = (k, v) => { r.headers[k] = v; return r; };
      return r;
    };
    const req = (auth) => ({ protocol: 'http', query: {}, headers: { host: 'nas.local:5000' }, auth, get(name) { return this.headers[name] || ''; } });

    let r = res();
    await route(req(null), r);
    assert.strictEqual(r.statusCode, 401, 'no session: refused');
    assert.deepStrictEqual(minted, []);

    r = res();
    await route(req({ via: 'token', userId: 7 }), r);
    assert.strictEqual(r.statusCode, 401, 'a bearer token cannot mint more tokens');

    r = res();
    await route(req({ via: 'session', userId: 7 }), r);
    assert.strictEqual(r.statusCode, 200);
    assert.deepStrictEqual(minted, [7]);
    const zip = await JSZip.loadAsync(r.body);
    const config = JSON.parse(await zip.file('helper-config.json').async('string'));
    assert.strictEqual(config.token, 'pv_d_7');
  });

  await test('helper sends the token as a Bearer header and explains a 401', async () => {
    const http = require('http');
    const helper = require('./printventory-helper');
    const seen = [];
    const server = http.createServer((req, res) => {
      seen.push(req.headers.authorization || null);
      if (!req.headers.authorization) { res.statusCode = 401; res.end('no'); return; }
      res.statusCode = 200;
      res.end('MODEL');
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const origin = 'http://127.0.0.1:' + server.address().port;
    const dest = require('path').join(require('os').tmpdir(), 'pv-helper-test-' + process.pid + '.stl');
    try {
      await assert.rejects(
        helper.downloadFile(origin + '/api/download/x.stl', dest, { tlsInsecure: false, allowedOrigin: origin, token: '' }),
        /requires accounts/
      );
      await helper.downloadFile(origin + '/api/download/x.stl', dest, { tlsInsecure: false, allowedOrigin: origin, token: 'pv_d_abc' });
      assert.deepStrictEqual(seen, [null, 'Bearer pv_d_abc']);
      assert.strictEqual(require('fs').readFileSync(dest, 'utf8'), 'MODEL');
    } finally {
      server.close();
      try { require('fs').unlinkSync(dest); } catch (_) { /* ignore */ }
    }
    const config = helper.loadConfig();
    assert.deepStrictEqual(config.tokens, {}, 'existing configs gain an empty token map');
    assert.strictEqual(helper.tokenForOrigin({ tokens: { 'http://a:1': 't' } }, 'http://a:1'), 't');
    assert.strictEqual(helper.tokenForOrigin({ tokens: { 'http://a:1': 't' } }, 'http://b:1'), '');
  });
}

main();
