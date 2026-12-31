'use strict';

/**
 * Role-based permissions for Server Mode.
 *
 * One declarative map drives every network enforcement point: the WebSocket IPC
 * dispatcher, the MCP tool dispatcher and the HTTP middleware. Every IPC channel
 * has an explicit minimum role; anything unlisted is admin-only (fail closed),
 * and `permissions.test.js` fails when a channel is added without a role.
 *
 * Roles are ordered: viewer < editor < admin.
 *   viewer — read-only: browse, search, preview, download.
 *   editor — viewer + edit library content (models, tags, collections, ...).
 *   admin  — everything: settings, users, files on disk, printers, backup.
 */

const ROLES = { viewer: 1, editor: 2, admin: 3 };
const ROLE_NAMES = Object.keys(ROLES);
const ROLE_LABELS = { viewer: 'Viewer', editor: 'Editor', admin: 'Admin' };

/** Never callable from a browser client, whatever the role. */
const NETWORK_BLOCKED = new Set([
  'get-db', // live better-sqlite3 handle; in-process only
  'database:start-transaction',
  'database:commit-transaction',
  'database:rollback-transaction',
  'report-server-thumbnail-progress',
  'report-server-thumbnail-complete',
  'report-server-thumbnail-error',
  'set-thumbnail-generation-active'
]);

// Read-only: every get-*/list-*/compute channel plus harmless client-side helpers.
const VIEWER_CHANNELS = [
  'is-server-mode', 'get-app-version', 'format-path-display', 'track-event', 'check-collect-usage',
  'check-for-updates', 'check-maintenance-on-launch', 'check-files-exist', 'get-gpu-info',
  // models + metadata
  'get-model', 'get-models-filtered', 'get-models-page', 'get-models-by-directory', 'get-models-by-designer',
  'get-all-models', 'get-all-model-references', 'get-parent-models', 'get-folder-tree', 'getTotalModelCount',
  'get-model-count-by-file-type-ids', 'get-additional-file-types-catalog', 'get-all-metadata', 'get-designers',
  'get-licenses', 'get-file-stats', 'get-stats', 'resolve-model-ids-by-paths', 'parent-safety-validate',
  // tags
  'get-all-tags', 'get-model-tags', 'get-group-tags', 'get-tags-for-paths', 'get-tag-model-count',
  // thumbnails / previews / file reads
  'getThumbnail', 'get-all-thumbnails', 'get-thumbnails-primary-batch', 'get-server-thumbnail-job-status',
  'get-models-without-thumbnails', 'get-models-needing-forced-thumbnails', 'get-models-with-default-thumbnails',
  'read-model-file', 'calculate-file-hash', 'getModelsWithoutHash', 'is-generating-hashes',
  'get3MFImages', 'get3MFSTL', 'getLYSImages', 'getF3DImages', 'getChituboxImages', 'getVoxlImages',
  'parse-3mf-preview', 'cancel-3mf-preview', 'extract-model-from-zip', 'delete-temp-file',
  'compute-stl-geometry', 'find-similar-models', 'find-near-duplicates', 'get-duplicates', 'get-duplicate-files',
  'dedup-list-ignores', 'dedup-match-moves', 'list-recently-removed',
  // filaments / parts / prints
  'get-all-filaments', 'get-model-filaments', 'get-filament-low-stock', 'get-filament-library-spend',
  'get-all-parts', 'get-print-events', 'get-print-stats', 'list-sliced-files', 'parse-sliced-file', 'get-print-queue',
  // collections / saved searches
  'collections-list', 'collections-for-model', 'collections-get-models', 'saved-searches-list',
  // printers (credential columns are masked for non-admins)
  'get-all-printers', 'get-printer-statuses', 'get-printer-maintenance-logs', 'get-printer-reminders',
  'get-due-maintenance-reminders', 'detect-slicers', 'get-slicers',
  // misc reads
  'fetch-thangs-page', 'fetch-makerworld-page', 'get-default-ai-prompt', 'get-default-extension-inbox-directory',
  'get-setting', 'getSetting', 'load-directory',
  // UI helpers that resolve per client
  'show-context-menu', 'execute-context-menu-action', 'open-model-viewer', 'show-input-dialog',
  'show-message', 'show-message-box',
  // account
  'auth-me', 'auth-change-password'
];

// Content edits. Everything here creates, updates or removes library content; nothing touches
// the host filesystem outside the library, settings, or other users.
const EDITOR_CHANNELS = [
  'save-model', 'save-model-batch', 'save-model-from-upload', 'update-models-batch', 'pull-3mf-metadata',
  'clear-new-model-flags', 'soft-delete-model', 'restore-model', 'undo-last-edit', 'record-undo-edit',
  'parent-safety-flatten', 'rename-metadata',
  'save-tag', 'rename-tag', 'delete-tag', 'apply-tags-to-models', 'generate-tags',
  'save-thumbnail', 'add-thumbnail', 'add-multiple-thumbnails', 'set-default-thumbnail', 'delete-thumbnail',
  'start-server-thumbnail-job', 'cancel-server-thumbnail-job',
  'calculate-missing-hashes', 'generateMissingHashes', 'cancel-hash-generation',
  'store-model-geometry', 'dedup-ignore-hash', 'dedup-unignore-hash',
  'ensure-model-embedding', 'bootstrap-model-embeddings',
  'scan-directory', 'upload-to-inbox', 'import-extension-inbox', 'save-model-tags',
  'save-filament', 'delete-filament', 'sync-spoolman-filaments',
  'save-part', 'delete-part',
  'log-print-event', 'log-print-events-batch', 'delete-print-event', 'set-print-status', 'set-print-status-batch',
  'attach-gcode-to-model', 'detach-gcode-from-model', 'index-sliced-files', 'move-print-queue-status',
  'collections-create', 'collections-rename', 'collections-delete', 'collections-add-models', 'collections-remove-models',
  'saved-searches-save', 'saved-searches-update', 'saved-searches-delete',
  'save-printer-maintenance-log', 'delete-printer-maintenance-log', 'save-printer-reminder',
  'delete-printer-reminder', 'complete-printer-reminder', 'dismiss-maintenance-reminder',
  'puter-ai-chat'
];

// Everything else: settings, users, host actions, files on disk, destructive bulk operations.
const ADMIN_CHANNELS = [
  // settings + host
  'save-setting', 'saveSetting', 'save-directory', 'open-file-dialog', 'open-folder-dialog',
  'list-directories', 'restart-server', 'quitApp', 'sync-local-http-server', 'start-extension-server',
  'stop-extension-server', 'send-support-logs', 'benchmark-database', 'benchmark-filesystem',
  'get-mcp-connection-info', 'open-external', 'open-update-page', 'open-path', 'show-item-in-folder',
  'open-file-in-slicer', 'open-slicer-dialog', 'execute-client-command',
  // TLS
  'get-tls-status', 'apply-tls-settings', 'generate-self-signed-cert',
  // slicers
  'save-slicer', 'delete-slicer', 'clear-and-save-slicers',
  // integrations
  'test-ai-config', 'test-spoolman-connection',
  // printers: credentials, discovery, physical actions
  'save-printer', 'delete-printer', 'discover-printers', 'get-local-scan-networks', 'test-printer-connection',
  'start-print-from-queue', 'send-sliced-to-printer',
  // library-wide destructive
  'delete-metadata', 'purge-models', 'purge-thumbnails', 'purge-trash', 'remove-models-by-file-type-ids',
  // files on disk
  'trash-file', 'delete-file', 'delete-files', 'move-files', 'extract-zip-archive',
  'organize-library-preview', 'organize-library-run', 'list-organize-sources',
  // backup / import / export
  'backup-database', 'restore-database', 'export-library', 'import-library', 'run-scheduled-backup',
  // users + tokens
  'users-list', 'users-create', 'users-update', 'users-set-password', 'users-delete',
  'tokens-list', 'tokens-create', 'tokens-revoke'
];

const CHANNEL_MIN_ROLE = {};
function registerChannels(role, channels) {
  for (const channel of channels) {
    if (NETWORK_BLOCKED.has(channel)) throw new Error(`Channel '${channel}' is both blocked and assigned a role`);
    if (CHANNEL_MIN_ROLE[channel]) throw new Error(`Channel '${channel}' assigned twice`);
    CHANNEL_MIN_ROLE[channel] = role;
  }
}
registerChannels('viewer', VIEWER_CHANNELS);
registerChannels('editor', EDITOR_CHANNELS);
registerChannels('admin', ADMIN_CHANNELS);

/** Fire-and-forget `type: 'send'` events a browser may broadcast. Anything else is dropped. */
const SEND_CHANNEL_MIN_ROLE = {};

const VIEWER_SEND_CHANNELS = [
  'open-tag-manager', 'open-filament-manager', 'open-printer-management', 'open-dedup', 'open-guide',
  'open-stats', 'open-theme-settings', 'open-parts-stock', 'open-metadata-editor', 'start-print-roulette',
  'native-prompt-response', 'pong',
  // admin-only dialogs; harmless to open, their contents are refused server-side
  'open-organize-library', 'open-backup-restore', 'open-mcp-server-settings', 'open-https-settings',
  'open-browser-extension-settings', 'open-slicer-settings', 'open-performance-settings'
];
const EDITOR_SEND_CHANNELS = [
  // these make the hidden worker window start jobs, so they are edits
  'regenerate-thumbnails', 'generate-missing-thumbnails', 'clear-new-flags',
  'puter-ai-chat-response'
];
for (const channel of VIEWER_SEND_CHANNELS) SEND_CHANNEL_MIN_ROLE[channel] = 'viewer';
for (const channel of EDITOR_SEND_CHANNELS) SEND_CHANNEL_MIN_ROLE[channel] = 'editor';

/** MCP tools (`TOOL_DEFINITIONS` in mcp-server.js). */
const VIEWER_MCP_TOOLS = [
  'search_models', 'get_model', 'get_library_stats', 'get_folder_tree', 'list_tags', 'list_filaments',
  'get_print_events', 'list_parent_models', 'list_designers', 'list_licenses', 'list_collections',
  'get_models_missing_thumbnails', 'get_models_with_default_thumbnails', 'get_thumbnails', 'find_similar',
  'find_duplicates', 'get_hash_status', 'check_files_exist', 'get_all_metadata', 'get_models_by_directory',
  'list_slicers'
];
const EDITOR_MCP_TOOLS = [
  'update_model', 'update_models_batch', 'add_tag', 'rename_tag', 'delete_tag', 'add_model_tags',
  'remove_model_tags', 'save_filament', 'delete_filament', 'set_model_filaments', 'log_print_event',
  'log_print_events_batch', 'delete_print_event', 'pull_3mf_metadata', 'generate_tags', 'set_thumbnail',
  'add_thumbnail', 'set_default_thumbnail', 'delete_thumbnail', 'create_collection', 'rename_metadata',
  'add_models_to_collection', 'remove_models_from_collection', 'calculate_missing_hashes', 'scan_directory',
  'sync_spoolman_filaments'
];
const ADMIN_MCP_TOOLS = [
  'delete_metadata', 'remove_model', 'trash_file', 'move_files', 'open_in_slicer', 'export_library',
  'backup_database'
];

const MCP_TOOL_MIN_ROLE = {};
function registerMcpTools(role, tools) {
  for (const tool of tools) {
    if (MCP_TOOL_MIN_ROLE[tool]) throw new Error(`MCP tool '${tool}' assigned twice`);
    MCP_TOOL_MIN_ROLE[tool] = role;
  }
}
registerMcpTools('viewer', VIEWER_MCP_TOOLS);
registerMcpTools('editor', EDITOR_MCP_TOOLS);
registerMcpTools('admin', ADMIN_MCP_TOOLS);

const SETTING_WRITE_CHANNELS = new Set(['save-setting', 'saveSetting']);
const SETTING_READ_CHANNELS = new Set(['get-setting', 'getSetting']);

/** Non-secret UI preferences that every role may write through save-setting. */
const PREFERENCE_SETTING_KEYS = /^(sortOption|gridView|theme|uiTheme|accentColor|keybindings|hidePrintStatusBadge|renderLighting|renderDelay|renderColor|previewTileSize|thumbnailBatchSize|maxThumbnailSize|maxConcurrentRenders|maxFileSizeMB|tosAcceptedDate|hasRunBefore|versionCheckPerformedOnStartup|latestVersion|lastUpdateCheck|lastDeclinedVersion|lastVersionCheck|pathMetadata[A-Za-z]+)$/;

/** Settings only an admin may read. */
const SECRET_SETTING_KEYS = new Set(['apiKey', 'spoolmanApiToken', 'maintenanceWebhookUrl', 'tlsEmail', 'tlsKeyPath']);
const SECRET_SETTING_KEY_PATTERN = /(webhook|token|secret|password|apikey|privatekey)/i;

const PRINTER_SECRET_COLUMNS = ['prusa_username', 'prusa_password', 'bambu_access_code', 'bambu_serial'];

function roleRank(role) {
  return ROLES[role] || 0;
}

function hasRole(principal, minRole) {
  return !!principal && roleRank(principal.role) >= ROLES[minRole];
}

function isAdmin(principal) {
  return hasRole(principal, 'admin');
}

function isPreferenceKey(key) {
  return typeof key === 'string' && PREFERENCE_SETTING_KEYS.test(key);
}

function isSecretSettingKey(key) {
  return typeof key === 'string' && (SECRET_SETTING_KEYS.has(key) || SECRET_SETTING_KEY_PATTERN.test(key));
}

function deny(code, message) {
  return { ok: false, code, message };
}

/**
 * Decide whether `principal` may invoke `channel` with `args` over the network.
 * Returns { ok: true } or { ok: false, code, message }.
 */
function authorizeChannel(principal, channel, args) {
  if (!principal || !ROLE_NAMES.includes(principal.role)) return deny('UNAUTHENTICATED', 'Not authenticated');
  if (typeof channel !== 'string' || NETWORK_BLOCKED.has(channel)) {
    return deny('FORBIDDEN', `Channel '${channel}' is not available over the network`);
  }
  // Settings are admin-only, except the handful of harmless UI preferences anyone may save.
  if (SETTING_WRITE_CHANNELS.has(channel) && isPreferenceKey(args && args[0])) {
    return { ok: true };
  }
  let minRole = CHANNEL_MIN_ROLE[channel];
  if (!minRole) {
    minRole = 'admin'; // fail closed; permissions.test.js keeps this from happening silently
  }
  if (!hasRole(principal, minRole)) {
    return deny('FORBIDDEN', `'${channel}' requires the ${ROLE_LABELS[minRole]} role`);
  }
  return { ok: true };
}

/** Fire-and-forget `type: 'send'` events. Unknown channels are dropped. */
function authorizeSendChannel(principal, channel) {
  if (!principal || !ROLE_NAMES.includes(principal.role)) return deny('UNAUTHENTICATED', 'Not authenticated');
  const minRole = SEND_CHANNEL_MIN_ROLE[channel];
  if (!minRole) return deny('FORBIDDEN', `Event '${channel}' cannot be sent by clients`);
  if (!hasRole(principal, minRole)) return deny('FORBIDDEN', `Event '${channel}' requires the ${ROLE_LABELS[minRole]} role`);
  return { ok: true };
}

function authorizeMcpTool(principal, toolName) {
  if (!principal || !ROLE_NAMES.includes(principal.role)) return deny('UNAUTHENTICATED', 'Not authenticated');
  const minRole = MCP_TOOL_MIN_ROLE[toolName];
  if (!minRole) return deny('FORBIDDEN', `Unknown MCP tool '${toolName}'`);
  if (!hasRole(principal, minRole)) {
    return deny('FORBIDDEN', `MCP tool '${toolName}' requires the ${ROLE_LABELS[minRole]} role`);
  }
  return { ok: true };
}

function filterMcpTools(principal, toolDefinitions) {
  return toolDefinitions.filter((tool) => authorizeMcpTool(principal, tool.name).ok);
}

function maskPrinters(printers) {
  if (!Array.isArray(printers)) return printers;
  return printers.map((printer) => {
    if (!printer || typeof printer !== 'object') return printer;
    const copy = { ...printer };
    for (const column of PRINTER_SECRET_COLUMNS) {
      if (column in copy) copy[column] = '';
    }
    return copy;
  });
}

/**
 * Strip secrets from a handler result for non-admin principals (and when there
 * is no principal at all). Returns the (possibly replaced) result.
 */
function filterResponse(principal, channel, args, result) {
  if (result == null || isAdmin(principal)) return result;
  if (SETTING_READ_CHANNELS.has(channel) && isSecretSettingKey(args && args[0])) return '';
  if (channel === 'get-all-printers') return maskPrinters(result);
  return result;
}

module.exports = {
  ROLES,
  ROLE_NAMES,
  ROLE_LABELS,
  NETWORK_BLOCKED,
  CHANNEL_MIN_ROLE,
  SEND_CHANNEL_MIN_ROLE,
  MCP_TOOL_MIN_ROLE,
  SETTING_WRITE_CHANNELS,
  SETTING_READ_CHANNELS,
  PRINTER_SECRET_COLUMNS,
  roleRank,
  hasRole,
  isAdmin,
  isPreferenceKey,
  isSecretSettingKey,
  authorizeChannel,
  authorizeSendChannel,
  authorizeMcpTool,
  filterMcpTools,
  maskPrinters,
  filterResponse
};
