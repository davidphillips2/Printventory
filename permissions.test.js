'use strict';

// Drift guard + behaviour tests for the Server Mode permission map.
//   ELECTRON_RUN_AS_NODE=1 npx electron permissions.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const permissions = require('./permissions');

const viewer = { userId: 1, role: 'viewer' };
const editor = { userId: 2, role: 'editor' };
const admin = { userId: 3, role: 'admin' };

function ipcHandlerChannels() {
  const main = fs.readFileSync(path.join(__dirname, 'main.js'), 'utf8');
  const channels = new Set();
  for (const re of [/ipcMain\.handle\(\s*'([^']+)'/g, /ipcHandlerRegistry\.set\(\s*'([^']+)'/g, /registerIpcHandler\(\s*'([^']+)'/g]) {
    let match;
    while ((match = re.exec(main))) channels.add(match[1]);
  }
  return channels;
}

function bridgeChannels() {
  const bridge = fs.readFileSync(path.join(__dirname, 'server-bridge.js'), 'utf8');
  const start = bridge.indexOf('const methodToChannel = {');
  const end = bridge.indexOf('};', start);
  assert.ok(start > 0 && end > start, 'methodToChannel map found');
  const channels = new Set();
  const re = /'([^']+)'\s*:\s*'([^']+)'/g;
  let match;
  const map = bridge.slice(start, end);
  while ((match = re.exec(map))) channels.add(match[2]);
  return channels;
}

function sendChannelsFromUi() {
  const files = fs.readdirSync(__dirname).filter((f) => f.endsWith('.js') || f === 'index.html');
  const channels = new Set();
  for (const file of files) {
    const src = fs.readFileSync(path.join(__dirname, file), 'utf8');
    const re = /electron\.send\(\s*['"]([A-Za-z0-9:_-]+)['"]/g;
    let match;
    while ((match = re.exec(src))) channels.add(match[1]);
  }
  return channels;
}

test('roles are ordered viewer < editor < admin', () => {
  assert.ok(permissions.ROLES.viewer < permissions.ROLES.editor);
  assert.ok(permissions.ROLES.editor < permissions.ROLES.admin);
  assert.equal(permissions.hasRole(editor, 'viewer'), true);
  assert.equal(permissions.hasRole(viewer, 'editor'), false);
  assert.equal(permissions.hasRole(admin, 'admin'), true);
  assert.equal(permissions.hasRole(null, 'viewer'), false);
});

test('every IPC handler channel has an explicit role or is network-blocked', () => {
  const channels = ipcHandlerChannels();
  assert.ok(channels.size > 200, `found ${channels.size} handler channels`);
  const unclassified = [...channels].filter((c) => !permissions.CHANNEL_MIN_ROLE[c] && !permissions.NETWORK_BLOCKED.has(c));
  assert.deepEqual(unclassified, [], 'add these channels to permissions.js');
});

test('every browser-bridge channel has an explicit role or is network-blocked', () => {
  const channels = bridgeChannels();
  assert.ok(channels.size > 150, `found ${channels.size} bridge channels`);
  const unclassified = [...channels].filter((c) => !permissions.CHANNEL_MIN_ROLE[c] && !permissions.NETWORK_BLOCKED.has(c));
  assert.deepEqual(unclassified, [], 'add these channels to permissions.js');
});

test('every classified channel exists (no stale entries hiding typos)', () => {
  const known = new Set([...ipcHandlerChannels(), ...bridgeChannels()]);
  const stale = Object.keys(permissions.CHANNEL_MIN_ROLE).filter((c) => !known.has(c));
  // Channels this feature adds are registered by main.js; everything else must be real.
  assert.deepEqual(stale, []);
});

test('every UI fire-and-forget send channel is classified', () => {
  const channels = sendChannelsFromUi();
  const unclassified = [...channels].filter((c) => !permissions.SEND_CHANNEL_MIN_ROLE[c]);
  assert.deepEqual(unclassified, [], 'add these events to permissions.js');
});

test('every MCP tool has an explicit role, and no stale tools are listed', () => {
  const { TOOL_DEFINITIONS } = require('./mcp-server');
  const names = TOOL_DEFINITIONS.map((t) => t.name);
  assert.ok(names.length >= 50, `found ${names.length} tools`);
  const unclassified = names.filter((n) => !permissions.MCP_TOOL_MIN_ROLE[n]);
  assert.deepEqual(unclassified, [], 'add these tools to permissions.js');
  const stale = Object.keys(permissions.MCP_TOOL_MIN_ROLE).filter((n) => !names.includes(n));
  assert.deepEqual(stale, []);
});

test('blocked channels are refused even for admins', () => {
  for (const channel of permissions.NETWORK_BLOCKED) {
    assert.equal(permissions.authorizeChannel(admin, channel).ok, false, channel);
  }
});

test('unknown channels fail closed to admin', () => {
  assert.equal(permissions.authorizeChannel(admin, 'brand-new-channel').ok, true);
  assert.equal(permissions.authorizeChannel(editor, 'brand-new-channel').code, 'FORBIDDEN');
  assert.equal(permissions.authorizeChannel(viewer, 'brand-new-channel').code, 'FORBIDDEN');
  assert.equal(permissions.authorizeChannel(null, 'get-model').code, 'UNAUTHENTICATED');
  assert.equal(permissions.authorizeChannel({ role: 'owner' }, 'get-model').code, 'UNAUTHENTICATED');
});

test('role boundaries on representative channels', () => {
  const cases = [
    ['get-model', [true, true, true]],
    ['get-all-models', [true, true, true]],
    ['read-model-file', [true, true, true]],
    ['show-context-menu', [true, true, true]],
    ['save-model', [false, true, true]],
    ['save-tag', [false, true, true]],
    ['delete-tag', [false, true, true]],
    ['soft-delete-model', [false, true, true]],
    ['scan-directory', [false, true, true]],
    ['upload-to-inbox', [false, true, true]],
    ['generate-tags', [false, true, true]],
    ['delete-file', [false, false, true]],
    ['trash-file', [false, false, true]],
    ['move-files', [false, false, true]],
    ['restore-database', [false, false, true]],
    ['save-printer', [false, false, true]],
    ['start-print-from-queue', [false, false, true]],
    ['execute-client-command', [false, false, true]],
    ['open-external', [false, false, true]],
    ['list-directories', [false, false, true]],
    ['restart-server', [false, false, true]],
    ['users-create', [false, false, true]],
    ['tokens-create', [false, false, true]],
    ['auth-me', [true, true, true]],
    ['get-all-printers', [true, true, true]]
  ];
  for (const [channel, expected] of cases) {
    assert.deepEqual([viewer, editor, admin].map((p) => permissions.authorizeChannel(p, channel, []).ok), expected, channel);
  }
});

test('save-setting is admin-only except for preference keys', () => {
  for (const channel of ['save-setting', 'saveSetting']) {
    assert.equal(permissions.authorizeChannel(viewer, channel, ['apiKey', 'x']).ok, false);
    assert.equal(permissions.authorizeChannel(editor, channel, ['stlHomeDirectories', '[]']).ok, false);
    assert.equal(permissions.authorizeChannel(editor, channel, ['serverHttpPort', '1']).ok, false);
    assert.equal(permissions.authorizeChannel(viewer, channel, ['gridView', 'list']).ok, true);
    assert.equal(permissions.authorizeChannel(viewer, channel, ['sortOption', 'name-asc']).ok, true);
    assert.equal(permissions.authorizeChannel(viewer, channel, ['pathMetadataUseDesigner', '1']).ok, true);
    assert.equal(permissions.authorizeChannel(editor, channel, ['theme', 'dark']).ok, true);
    assert.equal(permissions.authorizeChannel(admin, channel, ['apiKey', 'x']).ok, true);
  }
});

test('filterResponse masks secret settings and printer credentials for non-admins', () => {
  const printers = [{ id: 1, name: 'X1C', prusa_username: 'u', prusa_password: 'p', bambu_access_code: '12345678', bambu_serial: '01S00C', ip: '1.2.3.4' }];
  const masked = permissions.filterResponse(editor, 'get-all-printers', [], printers);
  assert.deepEqual(masked, [{ id: 1, name: 'X1C', prusa_username: '', prusa_password: '', bambu_access_code: '', bambu_serial: '', ip: '1.2.3.4' }]);
  assert.equal(printers[0].prusa_password, 'p', 'original object untouched');
  assert.deepEqual(permissions.filterResponse(admin, 'get-all-printers', [], printers), printers);
  assert.equal(permissions.filterResponse(viewer, 'getSetting', ['apiKey'], 'sk-secret'), '');
  assert.equal(permissions.filterResponse(viewer, 'get-setting', ['maintenanceWebhookUrl'], 'https://x'), '');
  assert.equal(permissions.filterResponse(viewer, 'getSetting', ['someSpoolmanToken'], 'x'), '');
  assert.equal(permissions.filterResponse(viewer, 'getSetting', ['gridView'], 'list'), 'list');
  assert.equal(permissions.filterResponse(viewer, 'getSetting', ['aiModel'], 'gpt'), 'gpt');
  assert.equal(permissions.filterResponse(admin, 'getSetting', ['apiKey'], 'sk-secret'), 'sk-secret');
  assert.equal(permissions.filterResponse(null, 'getSetting', ['apiKey'], 'sk-secret'), '', 'no principal: masked');
  assert.equal(permissions.filterResponse(viewer, 'getSetting', ['apiKey'], null), null);
});

test('MCP tools are gated and filterable by role', () => {
  const { TOOL_DEFINITIONS } = require('./mcp-server');
  assert.equal(permissions.authorizeMcpTool(viewer, 'search_models').ok, true);
  assert.equal(permissions.authorizeMcpTool(viewer, 'update_model').code, 'FORBIDDEN');
  assert.equal(permissions.authorizeMcpTool(editor, 'update_model').ok, true);
  assert.equal(permissions.authorizeMcpTool(editor, 'trash_file').code, 'FORBIDDEN');
  assert.equal(permissions.authorizeMcpTool(admin, 'trash_file').ok, true);
  assert.equal(permissions.authorizeMcpTool(admin, 'not_a_tool').ok, false);
  assert.equal(permissions.authorizeMcpTool(null, 'search_models').code, 'UNAUTHENTICATED');
  const names = permissions.filterMcpTools(viewer, TOOL_DEFINITIONS).map((t) => t.name);
  assert.ok(names.includes('search_models') && !names.includes('update_model'));
  assert.equal(permissions.filterMcpTools(admin, TOOL_DEFINITIONS).length, TOOL_DEFINITIONS.length);
});

test('fire-and-forget send events are gated', () => {
  assert.equal(permissions.authorizeSendChannel(viewer, 'open-dedup').ok, true);
  assert.equal(permissions.authorizeSendChannel(viewer, 'generate-missing-thumbnails').code, 'FORBIDDEN');
  assert.equal(permissions.authorizeSendChannel(editor, 'generate-missing-thumbnails').ok, true);
  assert.equal(permissions.authorizeSendChannel(admin, 'not-an-event').code, 'FORBIDDEN');
});
