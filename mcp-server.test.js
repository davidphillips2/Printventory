#!/usr/bin/env node
'use strict';

const assert = require('assert');
const {
  MCP_PROTOCOL_VERSION,
  listToolDefinitions,
  buildMcpClientConfig,
  toDataUrl,
  handleMcpJsonRpc,
  registerMcpRoutes
} = require('./mcp-server');

function test(name, fn) {
  try {
    const result = fn();
    if (result && typeof result.then === 'function') {
      return result.then(() => {
        console.log(`ok ${name}`);
      }).catch((err) => {
        console.error(`FAIL ${name}:`, err.message);
        process.exitCode = 1;
      });
    }
    console.log(`ok ${name}`);
  } catch (err) {
    console.error(`FAIL ${name}:`, err.message);
    process.exitCode = 1;
  }
}

function mockCtx(overrides) {
  return Object.assign({
    getVersion: () => '2.2.9',
    searchModels: async (filters) => ({ models: [], filters }),
    getModel: async (args) => ({ id: args.id || 1, filePath: args.filePath || '/m.stl' }),
    updateModel: async (args) => ({ ok: true, id: args.id }),
    getLibraryStats: async () => ({ totalModels: 3 }),
    getFolderTree: async () => ({ roots: [] }),
    listTags: async () => [{ id: 1, name: 'benchy' }],
    addTag: async (name) => ({ id: 2, name }),
    renameTag: async (args) => ({ ok: true, name: args.newName }),
    deleteTag: async (args) => ({ ok: true, id: args.id, name: args.name }),
    addModelTags: async (args) => ({ ok: true, tags: args.tags }),
    removeModelTags: async (args) => ({ ok: true, tags: args.tags }),
    listFilaments: async () => [{ id: 1, name: 'PLA' }],
    saveFilament: async (filament) => filament,
    deleteFilament: async (id) => ({ ok: true, id }),
    setModelFilaments: async (args) => ({ ok: true, filaments: args.filaments }),
    getPrintEvents: async () => ({ events: [] }),
    logPrintEvent: async (args) => ({ eventId: 1, outcome: args.outcome }),
    deletePrintEvent: async (eventId) => ({ deleted: true, eventId }),
    listParentModels: async () => ['kit'],
    renameMetadata: async (args) => ({ success: true, type: args.type }),
    deleteMetadata: async (args) => ({ success: true, type: args.type }),
    listDesigners: async () => ['A'],
    listLicenses: async () => ['CC'],
    getModelsMissingThumbnails: async (limit) => [{ id: 1, limit }],
    getThumbnails: async () => ({ thumbnails: [] }),
    setThumbnail: async () => ({ ok: true }),
    addThumbnail: async () => ({ ok: true }),
    setDefaultThumbnail: async (args) => ({ ok: true, index: args.index }),
    deleteThumbnail: async (args) => ({ ok: true, index: args.index }),
    listCollections: async () => [],
    createCollection: async (args) => ({ id: 1, name: args.name }),
    addModelsToCollection: async (args) => ({ collectionId: args.collectionId, added: (args.modelIds || []).length }),
    removeModelsFromCollection: async (args) => ({ collectionId: args.collectionId, removed: (args.modelIds || []).length }),
    findSimilar: async (args) => ({ modelId: args.id || 1, similar: [] }),
    findDuplicates: async (args) => ({ groupCount: 0, groups: [], includeZip: args.includeZip }),
    getHashStatus: async () => ({ generating: false, missingHash: 0 }),
    calculateMissingHashes: async () => ({ started: true, total: 0 }),
    checkFilesExist: async () => ({ checked: 0, missingCount: 0, results: [] }),
    getAllMetadata: async () => [],
    pull3mfMetadata: async () => ({ success: true }),
    generateTags: async () => ({ tags: [] }),
    updateModelsBatch: async (models) => ({ success: true, count: models.length }),
    logPrintEventsBatch: async () => [],
    getModelsByDirectory: async (args) => ({ count: 0, directory: args.directory, models: [] }),
    scanDirectory: async (args) => ({ success: true, directory: args.directory }),
    removeModel: async (args) => ({ success: true, confirm: args.confirm }),
    trashFile: async (args) => ({ success: true, confirm: args.confirm }),
    listSlicers: async () => [],
    openInSlicer: async () => ({ success: true }),
    moveFiles: async () => ({ success: true }),
    exportLibrary: async () => ({ success: true }),
    backupDatabase: async () => ({ success: true }),
    syncSpoolmanFilaments: async () => ({ success: true, created: 0, updated: 0 })
  }, overrides);
}

test('lists expected tools', () => {
  const names = listToolDefinitions().map((t) => t.name);
  assert.ok(names.includes('search_models'));
  assert.ok(names.includes('get_model'));
  assert.ok(names.includes('set_thumbnail'));
  assert.ok(names.includes('get_models_missing_thumbnails'));
  assert.ok(names.includes('delete_tag'));
  assert.ok(names.includes('rename_tag'));
  assert.ok(names.includes('add_model_tags'));
  assert.ok(names.includes('delete_filament'));
  assert.ok(names.includes('delete_print_event'));
  assert.ok(names.includes('delete_thumbnail'));
  assert.ok(names.includes('find_duplicates'));
  assert.ok(names.includes('calculate_missing_hashes'));
  assert.ok(names.includes('remove_model'));
  assert.ok(names.includes('trash_file'));
  assert.ok(names.includes('scan_directory'));
  assert.ok(names.includes('pull_3mf_metadata'));
});

test('buildMcpClientConfig uses streamable HTTP url', () => {
  const cfg = buildMcpClientConfig('http://127.0.0.1:5000/mcp');
  assert.strictEqual(cfg.mcpServers.printventory.url, 'http://127.0.0.1:5000/mcp');
});

test('toDataUrl accepts data URLs and raw base64', () => {
  assert.strictEqual(toDataUrl('data:image/png;base64,abc'), 'data:image/png;base64,abc');
  assert.ok(toDataUrl('iVBORw0KGgo').startsWith('data:image/png;base64,'));
  assert.ok(toDataUrl('/9j/xxxx').startsWith('data:image/jpeg;base64,'));
});

async function runAsync() {
  await test('initialize returns protocol and server info', async () => {
    const res = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'test' } }
    }, mockCtx());
    assert.strictEqual(res.result.protocolVersion, MCP_PROTOCOL_VERSION);
    assert.strictEqual(res.result.serverInfo.name, 'printventory');
    assert.strictEqual(res.result.serverInfo.version, '2.2.9');
    assert.ok(res.result.capabilities.tools);
  });

  await test('notifications/initialized returns null', async () => {
    const res = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      method: 'notifications/initialized'
    }, mockCtx());
    assert.strictEqual(res, null);
  });

  await test('tools/list returns definitions', async () => {
    const res = await handleMcpJsonRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' }, mockCtx());
    assert.ok(Array.isArray(res.result.tools));
    assert.ok(res.result.tools.length >= 10);
  });

  await test('tools/call search_models', async () => {
    const res = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'search_models', arguments: { search: 'boat', limit: 10 } }
    }, mockCtx({
      searchModels: async (filters) => {
        assert.strictEqual(filters.search, 'boat');
        assert.strictEqual(filters.limit, 10);
        return [{ id: 1, fileName: 'boat.stl' }];
      }
    }));
    assert.strictEqual(res.result.isError, undefined);
    assert.ok(res.result.content[0].text.includes('boat.stl'));
  });

  await test('tools/call unknown tool is tool error not jsonrpc error', async () => {
    const res = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'nope', arguments: {} }
    }, mockCtx());
    assert.strictEqual(res.result.isError, true);
    assert.ok(res.result.content[0].text.includes('Unknown tool'));
  });

  await test('unknown method returns -32601', async () => {
    const res = await handleMcpJsonRpc({ jsonrpc: '2.0', id: 5, method: 'resources/list' }, mockCtx());
    assert.strictEqual(res.error.code, -32601);
  });

  await test('set_thumbnail converts raw base64', async () => {
    let received;
    const res = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'set_thumbnail', arguments: { id: 9, image: 'iVBORw0KGgoAAAANS' } }
    }, mockCtx({
      setThumbnail: async (args) => {
        received = args;
        return { ok: true };
      }
    }));
    assert.ok(received.image.startsWith('data:image/png;base64,'));
    assert.strictEqual(received.id, 9);
    assert.ok(res.result.content[0].text.includes('ok'));
  });

  await test('tools/call delete_tag', async () => {
    let received;
    const res = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: { name: 'delete_tag', arguments: { name: 'obsolete' } }
    }, mockCtx({
      deleteTag: async (args) => {
        received = args;
        return { success: true, name: args.name };
      }
    }));
    assert.strictEqual(received.name, 'obsolete');
    assert.strictEqual(res.result.isError, undefined);
    assert.ok(res.result.content[0].text.includes('obsolete'));
  });

  await test('tools/call rename_tag', async () => {
    const res = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: { name: 'rename_tag', arguments: { id: 3, newName: 'boat' } }
    }, mockCtx({
      renameTag: async (args) => {
        assert.strictEqual(args.id, 3);
        assert.strictEqual(args.newName, 'boat');
        return { success: true, name: args.newName };
      }
    }));
    assert.ok(res.result.content[0].text.includes('boat'));
  });

  await test('tools/call find_duplicates', async () => {
    const res = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      id: 9,
      method: 'tools/call',
      params: { name: 'find_duplicates', arguments: { includeZip: true, limit: 10 } }
    }, mockCtx({
      findDuplicates: async (args) => {
        assert.strictEqual(args.includeZip, true);
        assert.strictEqual(args.limit, 10);
        return { groupCount: 1, groups: [{ hash: 'abc', files: [] }] };
      }
    }));
    assert.ok(res.result.content[0].text.includes('abc'));
  });

  await test('get_models_missing_thumbnails passes offset and excludeIds', async () => {
    let received;
    const res = await handleMcpJsonRpc({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: {
        name: 'get_models_missing_thumbnails',
        arguments: { limit: 25, offset: 40, excludeIds: [3, 3, '9', 0, 'nope'] }
      }
    }, mockCtx({
      getModelsMissingThumbnails: async (options) => {
        received = options;
        return [];
      }
    }));
    assert.strictEqual(received.limit, 25);
    assert.strictEqual(received.offset, 40);
    assert.deepStrictEqual(received.excludeIds, [3, 3, '9', 0, 'nope']);
    assert.strictEqual(res.result.isError, undefined);
    const tool = listToolDefinitions().find((entry) => entry.name === 'get_models_missing_thumbnails');
    assert.ok(tool.inputSchema.properties.offset);
    assert.ok(tool.inputSchema.properties.excludeIds);
  });

  // ---- Server Mode accounts: per-tool role gating ----

  await test('tools/list only shows tools the role may call', async () => {
    const listFor = async (principal) => (await handleMcpJsonRpc({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, mockCtx({}), principal)).result.tools;
    const all = await listFor(null);
    const viewer = await listFor({ userId: 1, role: 'viewer' });
    const editor = await listFor({ userId: 1, role: 'editor' });
    const admin = await listFor({ userId: 1, role: 'admin' });
    assert.strictEqual(all.length, listToolDefinitions().length, 'no principal = no accounts enforced (desktop)');
    assert.strictEqual(admin.length, all.length);
    assert.ok(viewer.length < editor.length && editor.length < admin.length);
    assert.ok(viewer.some((t) => t.name === 'search_models'));
    assert.ok(!viewer.some((t) => t.name === 'update_model'));
    assert.ok(editor.some((t) => t.name === 'update_model'));
    assert.ok(!editor.some((t) => t.name === 'trash_file'));
  });

  await test('tools/call is refused below the required role and never reaches ctx', async () => {
    let called = 0;
    const ctx = mockCtx({
      deleteTag: async () => { called += 1; return { ok: true }; },
      trashFile: async () => { called += 1; return { ok: true }; }
    });
    const call = (principal, name) => handleMcpJsonRpc({
      jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name, arguments: { name: 'x', filePath: '/m.stl' } }
    }, ctx, principal);

    // Deleting a tag is an editor action; deleting a file on disk is admin-only.
    let res = await call({ userId: 1, role: 'viewer' }, 'delete_tag');
    assert.ok(res.result.isError, JSON.stringify(res));
    assert.ok(res.result.content[0].text.includes('Editor'));
    assert.strictEqual(called, 0, 'handler not invoked');

    res = await call({ userId: 1, role: 'editor' }, 'delete_tag');
    assert.strictEqual(res.result.isError, undefined);
    assert.strictEqual(called, 1);

    res = await call({ userId: 1, role: 'editor' }, 'trash_file');
    assert.ok(res.result.isError, JSON.stringify(res));
    assert.ok(res.result.content[0].text.includes('Admin'));
    assert.strictEqual(called, 1, 'file deletion not invoked for an editor');

    res = await call({ userId: 1, role: 'admin' }, 'trash_file');
    assert.strictEqual(res.result.isError, undefined);
    assert.strictEqual(called, 2);
  });

  await test('registerMcpRoutes with accounts on accepts bearer tokens only', async () => {
    const handlers = {};
    registerMcpRoutes({
      post: (p, h) => { handlers.post = h; },
      get: (p, h) => { handlers.get = h; },
      delete: (p, h) => { handlers.del = h; }
    }, mockCtx({}), { auth: true });

    const mockRes = () => {
      const res = { statusCode: 200, body: null, headers: {} };
      res.status = (c) => { res.statusCode = c; return res; };
      res.json = (b) => { res.body = b; return res; };
      res.setHeader = (k, v) => { res.headers[k] = v; return res; };
      res.end = () => res;
      return res;
    };
    const body = { jsonrpc: '2.0', id: 1, method: 'tools/list' };

    let res = mockRes();
    await handlers.post({ headers: {}, body }, res);
    assert.strictEqual(res.statusCode, 401, 'no principal');

    res = mockRes();
    await handlers.post({ headers: {}, auth: { via: 'session', role: 'admin' }, body }, res);
    assert.strictEqual(res.statusCode, 401, 'a browser session cookie is not enough');

    res = mockRes();
    await handlers.post({ headers: {}, auth: { via: 'token', userId: 5, role: 'viewer' }, body }, res);
    assert.strictEqual(res.statusCode, 200);
    assert.ok(res.body.result.tools.some((t) => t.name === 'search_models'));
    assert.ok(!res.body.result.tools.some((t) => t.name === 'remove_model'));

    const cfg = buildMcpClientConfig('http://host:5000/mcp', 'pv_m_secret');
    assert.deepStrictEqual(cfg.mcpServers.printventory.headers, { Authorization: 'Bearer pv_m_secret' });
    assert.strictEqual(buildMcpClientConfig('http://host:5000/mcp').mcpServers.printventory.headers, undefined);
  });
}

runAsync().then(() => {
  if (process.exitCode) process.exit(process.exitCode);
});
