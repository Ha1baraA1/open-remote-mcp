export type EnvMeta = { updatedAt: string; source: string; version: number; uncertain?: boolean };
export type EnvRow = {
  key: number; name: string; mode: 'keep' | 'value' | 'from'; value: string; fromVersion: number;
  hashed: boolean; requiresValue: boolean; meta?: EnvMeta;
  restore?: { name: string; mode: 'keep' | 'from'; fromVersion: number };
};
export type DraftFields = {
  workspace: string; allowedRoots: string; denyNames: string; denyPaths: string; readonlyPaths: string;
  engine: string; ignoreFiles: { root: string; file: string }[]; ignoreRules: { path: string; mode: string }[];
  shell: string; loginEnv: boolean; env: EnvRow[];
};
export type Draft = DraftFields & { baseVersion: number; baseStateRevision: number };

const STORAGE_KEY = 'remote-mcp.device-config.reauth-draft';
const TTL_MS = 15 * 60 * 1000;
const MAX_TEXT = 65_536;
const MAX_PATH = 4096;
const MAX_NAME = 255;
const MAX_LIST = 256;
const MAX_ENV = 128;
const MAX_SEARCH_ENTRIES = 2048;
const MAX_RECORD = 262_144;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const ENV_REF = /^\$\{env:[A-Za-z_][A-Za-z0-9_]{0,127}\}$/;

const encoder = new TextEncoder();

function utf8Bytes(value: string): number {
  return encoder.encode(value).length;
}

function isValidSingleLineText(value: unknown, maxBytes: number): value is string {
  return (
    typeof value === 'string' &&
    !/[\uD800-\uDFFF]/.test(value) &&
    !/[\x00-\x1f\x7f]/.test(value) &&
    utf8Bytes(value) <= maxBytes
  );
}

const omissionNames = [
  'workspace', 'allowedRoots', 'denyNames', 'denyPaths', 'readonlyPaths', 'engine', 'ignoreFiles',
  'ignoreRules', 'shell', 'loginEnv', 'env', 'envName', 'envValue',
] as const;
export type DraftOmission = typeof omissionNames[number];

export type RecoveredDraft = {
  baseVersion: number;
  baseStateRevision: number;
  draft: Partial<DraftFields>;
  omittedFields: DraftOmission[];
};

type StoredRestore = { name: string; mode: 'keep' | 'from'; fromVersion: number };
type StoredEnvRow = { name: string; mode: 'keep' | 'from' | 'value'; fromVersion: number; ref?: string; restore?: StoredRestore };
type StoredDraft = Partial<Omit<DraftFields, 'env'>> & { env?: StoredEnvRow[] };

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function hasOnly(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).every(key => keys.includes(key));
}

function isVersion(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isIdentity(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_PATH;
}

function isPath(value: unknown, absolute: boolean): value is string {
  if (!isValidSingleLineText(value, MAX_PATH)) return false;
  if (value === '') return true;
  if (!absolute) return true;
  return (
    value.startsWith('/') ||
    value === '~' ||
    value.startsWith('~/') ||
    /^[A-Za-z]:[\\/]/.test(value) ||
    /^\\\\[^\\]+\\[^\\]+/.test(value)
  );
}

function isPathLines(value: unknown, absolute: boolean): value is string {
  if (typeof value !== 'string' || utf8Bytes(value) > MAX_TEXT) return false;
  const lines = value.split('\n');
  return lines.filter(Boolean).length <= MAX_LIST && lines.every(line => isPath(line, absolute));
}

function isNameLine(line: string): boolean {
  if (!isValidSingleLineText(line, MAX_NAME)) return false;
  if (line === '') return true;
  const trimmed = line.trim();
  return trimmed !== '.' && trimmed !== '..' && !line.includes('/');
}

function isNameLines(value: unknown): value is string {
  if (typeof value !== 'string' || utf8Bytes(value) > MAX_TEXT) return false;
  const lines = value.split('\n');
  return lines.filter(Boolean).length <= MAX_LIST && lines.every(isNameLine);
}

function isEngine(value: unknown): value is 'auto' | 'native' | 'rg' {
  return value === 'auto' || value === 'native' || value === 'rg';
}

function isIgnoreFiles(value: unknown): value is Draft['ignoreFiles'] {
  return Array.isArray(value) && value.length <= MAX_SEARCH_ENTRIES && value.every(item =>
    isObject(item) && hasOnly(item, ['root', 'file']) && isPath(item.root, false) && isPath(item.file, false));
}

function isIgnoreRules(value: unknown): value is Draft['ignoreRules'] {
  return Array.isArray(value) && value.length <= MAX_SEARCH_ENTRIES && value.every(item =>
    isObject(item) && hasOnly(item, ['path', 'mode']) && isPath(item.path, false) && (item.mode === 'respect' || item.mode === 'skip'));
}

function isRestore(value: unknown): value is StoredRestore {
  if (!isObject(value) || !hasOnly(value, ['name', 'mode', 'fromVersion']) ||
      typeof value.name !== 'string' || !ENV_NAME.test(value.name) || !isVersion(value.fromVersion)) return false;
  return (value.mode === 'keep' && value.fromVersion === 0) || (value.mode === 'from' && value.fromVersion > 0);
}

function storeEnv(rows: EnvRow[], omitted: Set<DraftOmission>): StoredEnvRow[] | undefined {
  if (!Array.isArray(rows) || rows.length > MAX_ENV) {
    omitted.add('env');
    return undefined;
  }
  return rows.flatMap(row => {
    const rawName = typeof row.name === 'string' ? row.name.trim() : '';
    const name = ENV_NAME.test(rawName) ? rawName : '';
    if (!rawName && row.mode === 'value' && !row.value && !row.requiresValue && !row.restore) return [];
    if (rawName && !name) omitted.add('envName');

    if (name && row.mode === 'keep' && row.fromVersion === 0) return [{ name, mode: 'keep' as const, fromVersion: 0 }];
    if (name && row.mode === 'from' && isVersion(row.fromVersion) && row.fromVersion > 0) {
      return [{ name, mode: 'from' as const, fromVersion: row.fromVersion }];
    }
    if (row.mode !== 'value') omitted.add('env');

    const entry: StoredEnvRow = { name, mode: 'value', fromVersion: 0 };
    if (row.mode === 'value' && !row.requiresValue && ENV_REF.test(row.value)) entry.ref = row.value;
    else if (name || row.value || row.requiresValue || row.mode !== 'value') omitted.add('envValue');
    if (row.restore) {
      if (isRestore(row.restore)) entry.restore = { name: row.restore.name, mode: row.restore.mode, fromVersion: row.restore.fromVersion };
      else omitted.add('env');
    }
    return [entry];
  });
}

function isStoredEnv(value: unknown): value is StoredEnvRow[] {
  return Array.isArray(value) && value.length <= MAX_ENV && value.every(row => {
    if (!isObject(row) || !hasOnly(row, ['name', 'mode', 'fromVersion', 'ref', 'restore']) ||
        typeof row.name !== 'string' || (row.name !== '' && !ENV_NAME.test(row.name)) || !isVersion(row.fromVersion)) return false;
    if (row.mode === 'keep') return Boolean(row.name) && row.fromVersion === 0 && row.ref === undefined && row.restore === undefined;
    if (row.mode === 'from') return Boolean(row.name) && row.fromVersion > 0 && row.ref === undefined && row.restore === undefined;
    return row.mode === 'value' && row.fromVersion === 0 && (row.ref === undefined || (typeof row.ref === 'string' && ENV_REF.test(row.ref))) &&
      (row.restore === undefined || isRestore(row.restore));
  });
}

function restoreEnv(rows: StoredEnvRow[]): EnvRow[] {
  return rows.map((row, index) => {
    const entry: EnvRow = {
      key: index + 1, name: row.name, mode: row.mode, value: row.ref ?? '', fromVersion: row.fromVersion,
      hashed: !row.ref, requiresValue: row.mode === 'value' && row.ref === undefined,
    };
    if (row.restore) entry.restore = { name: row.restore.name, mode: row.restore.mode, fromVersion: row.restore.fromVersion };
    return entry;
  });
}

function storeDraft(draft: Draft, omitted: Set<DraftOmission>): StoredDraft {
  const safe: StoredDraft = {};
  if (isPath(draft.workspace, true)) safe.workspace = draft.workspace; else omitted.add('workspace');
  if (isPathLines(draft.allowedRoots, true)) safe.allowedRoots = draft.allowedRoots; else omitted.add('allowedRoots');
  if (isNameLines(draft.denyNames)) safe.denyNames = draft.denyNames; else omitted.add('denyNames');
  if (isPathLines(draft.denyPaths, true)) safe.denyPaths = draft.denyPaths; else omitted.add('denyPaths');
  if (isPathLines(draft.readonlyPaths, true)) safe.readonlyPaths = draft.readonlyPaths; else omitted.add('readonlyPaths');
  if (isEngine(draft.engine)) safe.engine = draft.engine; else omitted.add('engine');
  if (isIgnoreFiles(draft.ignoreFiles)) safe.ignoreFiles = draft.ignoreFiles.map(item => ({ root: item.root, file: item.file })); else omitted.add('ignoreFiles');
  if (isIgnoreRules(draft.ignoreRules)) safe.ignoreRules = draft.ignoreRules.map(item => ({ path: item.path, mode: item.mode })); else omitted.add('ignoreRules');
  if (isPath(draft.shell, true)) safe.shell = draft.shell; else omitted.add('shell');
  if (typeof draft.loginEnv === 'boolean') safe.loginEnv = draft.loginEnv; else omitted.add('loginEnv');
  const env = storeEnv(draft.env, omitted);
  if (env) safe.env = env;
  return safe;
}

function readDraft(value: unknown): Partial<DraftFields> | null {
  if (!isObject(value) || !hasOnly(value, [
    'workspace', 'allowedRoots', 'denyNames', 'denyPaths', 'readonlyPaths', 'engine',
    'ignoreFiles', 'ignoreRules', 'shell', 'loginEnv', 'env',
  ])) return null;
  const draft: Partial<DraftFields> = {};
  if (value.workspace !== undefined) { if (!isPath(value.workspace, true)) return null; draft.workspace = value.workspace; }
  if (value.allowedRoots !== undefined) { if (!isPathLines(value.allowedRoots, true)) return null; draft.allowedRoots = value.allowedRoots; }
  if (value.denyNames !== undefined) { if (!isNameLines(value.denyNames)) return null; draft.denyNames = value.denyNames; }
  if (value.denyPaths !== undefined) { if (!isPathLines(value.denyPaths, true)) return null; draft.denyPaths = value.denyPaths; }
  if (value.readonlyPaths !== undefined) { if (!isPathLines(value.readonlyPaths, true)) return null; draft.readonlyPaths = value.readonlyPaths; }
  if (value.engine !== undefined) { if (!isEngine(value.engine)) return null; draft.engine = value.engine; }
  if (value.ignoreFiles !== undefined) { if (!isIgnoreFiles(value.ignoreFiles)) return null; draft.ignoreFiles = value.ignoreFiles.map(item => ({ root: item.root, file: item.file })); }
  if (value.ignoreRules !== undefined) { if (!isIgnoreRules(value.ignoreRules)) return null; draft.ignoreRules = value.ignoreRules.map(item => ({ path: item.path, mode: item.mode })); }
  if (value.shell !== undefined) { if (!isPath(value.shell, true)) return null; draft.shell = value.shell; }
  if (value.loginEnv !== undefined) { if (typeof value.loginEnv !== 'boolean') return null; draft.loginEnv = value.loginEnv; }
  if (value.env !== undefined) { if (!isStoredEnv(value.env)) return null; draft.env = restoreEnv(value.env); }
  return draft;
}

export function saveDeviceDraft(userId: string, deviceId: string, generation: string, draft: Draft): DraftOmission[] {
  const { baseVersion, baseStateRevision } = draft;
  if (!isIdentity(userId) || !isIdentity(deviceId) || !isIdentity(generation) ||
      !isVersion(baseVersion) || !isVersion(baseStateRevision)) throw new Error('Invalid draft identity or baseline');
  const omitted = new Set<DraftOmission>();
  const safe = storeDraft(draft, omitted);
  const omittedFields = [...omitted];
  const record = JSON.stringify({ schema: 3, savedAt: Date.now(), userId, deviceId, generation, baseVersion, baseStateRevision, draft: safe, omittedFields });
  if (record.length > MAX_RECORD) throw new Error('Draft is too large to save');
  window.sessionStorage.setItem(STORAGE_KEY, record);
  return omittedFields;
}

export function takeDeviceDraft(userId: string, deviceId: string, generation: string): RecoveredDraft | null {
  const stored = window.sessionStorage.getItem(STORAGE_KEY);
  if (stored === null) return null;
  window.sessionStorage.removeItem(STORAGE_KEY);
  if (!isIdentity(userId) || !isIdentity(deviceId) || !isIdentity(generation) || stored.length > MAX_RECORD) return null;
  let parsed: unknown;
  try { parsed = JSON.parse(stored) as unknown; } catch { return null; }
  if (!isObject(parsed) || !hasOnly(parsed, ['schema', 'savedAt', 'userId', 'deviceId', 'generation', 'baseVersion', 'baseStateRevision', 'draft', 'omittedFields']) ||
      parsed.schema !== 3 || parsed.userId !== userId || parsed.deviceId !== deviceId || parsed.generation !== generation ||
      !isVersion(parsed.baseVersion) || !isVersion(parsed.baseStateRevision) ||
      typeof parsed.savedAt !== 'number' || !Number.isSafeInteger(parsed.savedAt) || parsed.savedAt > Date.now() || Date.now() - parsed.savedAt > TTL_MS ||
      !Array.isArray(parsed.omittedFields) || parsed.omittedFields.length > omissionNames.length ||
      !parsed.omittedFields.every(item => typeof item === 'string' && (omissionNames as readonly string[]).includes(item))) return null;
  const draft = readDraft(parsed.draft);
  if (!draft) return null;
  const omitted = new Set(parsed.omittedFields as DraftOmission[]);
  const fields = ['workspace', 'allowedRoots', 'denyNames', 'denyPaths', 'readonlyPaths', 'engine', 'ignoreFiles', 'ignoreRules', 'shell', 'loginEnv', 'env'] as const;
  if (fields.some(field => !Object.hasOwn(draft, field) && !omitted.has(field))) return null;
  if (draft.env?.some(row => row.requiresValue) && !omitted.has('envValue')) return null;
  return { baseVersion: parsed.baseVersion, baseStateRevision: parsed.baseStateRevision, draft, omittedFields: [...omitted] };
}

export function clearDeviceDraft(): void {
  window.sessionStorage.removeItem(STORAGE_KEY);
}
