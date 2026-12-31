import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';

import { clearDeviceDraft, saveDeviceDraft, takeDeviceDraft, type Draft, type EnvRow } from '#src/lib/device-config-draft.ts';
import { draftConflicts, draftFromEdit, toPayload } from '#src/pages/device-config/types.ts';

const storageKey = 'remote-mcp.device-config.reauth-draft';
const identity = ['user-a', 'device-a', 'generation-a'] as const;

class MemoryStorage {
  private values = new Map<string, string>();
  failGet = false;
  failSet = false;
  failRemove = false;

  getItem(key: string): string | null {
    if (this.failGet) throw new Error('storage unavailable');
    return this.values.get(key) ?? null;
  }

  setItem(key: string, value: string): void {
    if (this.failSet) throw new Error('storage unavailable');
    this.values.set(key, value);
  }

  removeItem(key: string): void {
    if (this.failRemove) throw new Error('storage unavailable');
    this.values.delete(key);
  }
}

let storage: MemoryStorage;

beforeEach(() => {
  storage = new MemoryStorage();
  Object.defineProperty(globalThis, 'window', { configurable: true, value: { sessionStorage: storage } });
});

function row(name: string, value: string, overrides: Partial<EnvRow> = {}): EnvRow {
  return { key: 1, name, mode: 'value', value, fromVersion: 0, hashed: false, requiresValue: false, ...overrides };
}

function draft(overrides: Partial<Draft> = {}): Draft {
  return {
    baseVersion: 1, baseStateRevision: 11,
    workspace: '/home/user/work', allowedRoots: '/home/user/work\n/tmp/data', denyNames: 'node_modules',
    denyPaths: '/home/user/private', readonlyPaths: '/home/user/read-only', engine: 'rg',
    ignoreFiles: [{ root: '.', file: '.ignore' }], ignoreRules: [{ path: '/tmp/cache', mode: 'skip' }],
    shell: '/bin/bash', loginEnv: true, env: [], ...overrides,
  };
}

function record(): Record<string, any> {
  const saved = storage.getItem(storageKey);
  assert.ok(saved);
  return JSON.parse(saved) as Record<string, any>;
}

test('recovers structured changes and pure references without storing literal environment values', () => {
  const literal = 'test-secret-do-not-store';
  const mixed = 'prefix-${env:HOME}-suffix';
  const input = draft({
    baseVersion: 7, baseStateRevision: 23,
    env: [
      row('TOKEN', literal),
      row('EMPTY', ''),
      row('MIXED', mixed),
      row('HOME_DIR', '${env:HOME}'),
      row('KEPT', '', { mode: 'keep', hashed: true }),
      row('HISTORY', '', { mode: 'from', fromVersion: 4, hashed: true }),
      row('REPLACING', literal, { hashed: true, restore: { name: 'REPLACING', mode: 'from', fromVersion: 3 } }),
    ],
  });

  assert.deepEqual(saveDeviceDraft(...identity, input), ['envValue']);
  const saved = storage.getItem(storageKey);
  assert.ok(saved);
  assert.ok(!saved.includes(literal) && !saved.includes(mixed), 'literal values must not appear in storage');
  assert.ok(saved.includes('${env:HOME}'));

  const restored = takeDeviceDraft(...identity);
  assert.ok(restored);
  assert.equal(restored.baseVersion, 7);
  assert.equal(restored.baseStateRevision, 23);
  assert.equal(draftConflicts(restored, { desiredVersion: 7, stateRevision: 23 }), false);
  assert.equal(draftConflicts(restored, { desiredVersion: 7, stateRevision: 24 }), true);
  assert.deepEqual(restored.omittedFields, ['envValue']);
  assert.equal(restored.draft.workspace, input.workspace);
  assert.equal(restored.draft.allowedRoots, input.allowedRoots);
  assert.equal(restored.draft.shell, input.shell);
  assert.equal(restored.draft.engine, input.engine);
  assert.equal(restored.draft.loginEnv, input.loginEnv);
  assert.deepEqual(restored.draft.ignoreFiles, input.ignoreFiles);
  assert.deepEqual(restored.draft.ignoreRules, input.ignoreRules);
  const env = restored.draft.env;
  assert.ok(env);
  for (const name of ['TOKEN', 'EMPTY', 'MIXED', 'REPLACING']) {
    const entry = env.find(item => item.name === name);
    assert.ok(entry?.mode === 'value' && entry.value === '' && entry.requiresValue, `${name} must require explicit input`);
  }
  assert.ok(env.some(item => item.name === 'HOME_DIR' && item.value === '${env:HOME}' && !item.requiresValue));
  assert.ok(env.some(item => item.name === 'KEPT' && item.mode === 'keep'));
  assert.ok(env.some(item => item.name === 'HISTORY' && item.mode === 'from' && item.fromVersion === 4));
  assert.ok(env.some(item => item.name === 'REPLACING' && item.restore?.mode === 'from' && item.restore.fromVersion === 3));
  assert.equal(takeDeviceDraft(...identity), null);
});

test('consumes records and rejects a different account, device or generation', () => {
  for (const other of [
    ['user-b', 'device-a', 'generation-a'],
    ['user-a', 'device-b', 'generation-a'],
    ['user-a', 'device-a', 'generation-b'],
  ] as const) {
    saveDeviceDraft(...identity, draft());
    assert.equal(takeDeviceDraft(...other), null);
    assert.equal(takeDeviceDraft(...identity), null);
  }
});

test('rejects expired and future records', () => {
  for (const savedAt of [Date.now() - 15 * 60 * 1000 - 1000, Date.now() + 60_000]) {
    saveDeviceDraft(...identity, draft());
    const saved = record();
    saved.savedAt = savedAt;
    storage.setItem(storageKey, JSON.stringify(saved));
    assert.equal(takeDeviceDraft(...identity), null);
    assert.equal(storage.getItem(storageKey), null);
  }
});

test('rejects malformed or tampered records before restoring any fields', () => {
  const changes: ((saved: Record<string, any>) => void)[] = [
    saved => { delete saved.generation; },
    saved => { saved.baseVersion = -1; },
    saved => { saved.baseStateRevision = -1; },
    saved => { delete saved.baseStateRevision; },
    saved => { saved.draft.env[0].ref = 'not-a-pure-reference'; },
    saved => { saved.draft.env[0].value = 'unexpected-value'; },
    saved => { saved.draft.workspace = 'https://example.invalid/credential'; },
    saved => { saved.draft.unexpected = 'unexpected-value'; },
    saved => { saved.omittedFields = []; },
  ];
  for (const change of changes) {
    saveDeviceDraft(...identity, draft({ env: [row('TOKEN', 'not-stored')] }));
    const saved = record();
    change(saved);
    storage.setItem(storageKey, JSON.stringify(saved));
    assert.equal(takeDeviceDraft(...identity), null);
    assert.equal(storage.getItem(storageKey), null);
  }

  storage.setItem(storageKey, '{invalid json');
  assert.equal(takeDeviceDraft(...identity), null);
});

test('omits fields that fail structural validation and reports their names', () => {
  const slashName = 'nested/name';
  const input = draft({ workspace: '/home/user\u0007control', allowedRoots: 'relative', denyNames: slashName, env: [row('invalid=name', 'secret')] });
  const omitted = saveDeviceDraft(...identity, input);
  assert.ok(omitted.includes('workspace') && omitted.includes('allowedRoots'));
  assert.ok(omitted.includes('denyNames'));
  assert.ok(!storage.getItem(storageKey)?.includes(slashName));
  assert.ok(omitted.includes('envName') && omitted.includes('envValue'));
  const restored = takeDeviceDraft(...identity);
  assert.ok(restored);
  assert.equal(restored.draft.workspace, undefined);
  assert.equal(restored.draft.allowedRoots, undefined);
  assert.ok(restored.draft.env?.[0].name === '' && restored.draft.env[0].requiresValue);
});

test('preserves valid host paths and filenames containing @ + ~ = $ , [ ] characters', () => {
  const input = draft({
    workspace: '~/work/c++/node@20/[build]=prod,$1',
    allowedRoots: '/opt/toolchain@1.2+3\n~/projects/[alpha,beta]',
    denyPaths: '/opt/@cache+tmp/[0-9]/secret',
    denyNames: '.env.local+backup@1',
    ignoreFiles: [{ root: '~/projects/[alpha,beta]', file: '.gitignore+local' }],
    ignoreRules: [{ path: '**/@cache+tmp/[0-9]/*', mode: 'skip' }],
  });
  const omitted = saveDeviceDraft(...identity, input);
  assert.deepEqual(omitted, []);
  const restored = takeDeviceDraft(...identity);
  assert.ok(restored);
  assert.equal(restored.draft.workspace, input.workspace);
  assert.equal(restored.draft.allowedRoots, input.allowedRoots);
  assert.equal(restored.draft.denyPaths, input.denyPaths);
  assert.equal(restored.draft.denyNames, input.denyNames);
  assert.deepEqual(restored.draft.ignoreFiles, input.ignoreFiles);
  assert.deepEqual(restored.draft.ignoreRules, input.ignoreRules);
});

test('accepts valid list sizes, while oversized lists are reported as omitted', () => {
  const paths = Array.from({ length: 256 }, (_, index) => `/home/user/project-${index}`).join('\n');
  const ignoreFiles = Array.from({ length: 1000 }, (_, index) => ({ root: '.', file: `.ignore-${index}` }));
  saveDeviceDraft(...identity, draft({ allowedRoots: `${paths}\n${'\n'.repeat(300)}`, ignoreFiles }));
  const restored = takeDeviceDraft(...identity);
  assert.ok(restored);
  assert.equal(restored.draft.allowedRoots, `${paths}\n${'\n'.repeat(300)}`);
  assert.deepEqual(restored.draft.ignoreFiles, ignoreFiles);
  assert.ok(!restored.omittedFields.includes('allowedRoots'));

  const omitted = saveDeviceDraft(...identity, draft({ allowedRoots: `${paths}\n/home/user/one-more` }));
  assert.ok(omitted.includes('allowedRoots'));
  assert.equal(takeDeviceDraft(...identity)?.draft.allowedRoots, undefined);
});

test('propagates storage failures rather than claiming recovery succeeded', () => {
  storage.failSet = true;
  assert.throws(() => saveDeviceDraft(...identity, draft()));
  storage.failSet = false;
  saveDeviceDraft(...identity, draft());
  storage.failGet = true;
  assert.throws(() => takeDeviceDraft(...identity));
  storage.failGet = false;
  storage.failRemove = true;
  assert.throws(() => takeDeviceDraft(...identity));
  assert.throws(() => clearDeviceDraft());
});

test('rejects legacy drafts with no device generation, even with a matching revision', () => {
  for (const schema of [1, 2]) {
    saveDeviceDraft(...identity, draft());
    const legacy = record();
    legacy.schema = schema;
    delete legacy.generation;
    if (schema === 1) delete legacy.baseStateRevision;
    storage.setItem(storageKey, JSON.stringify(legacy));
    assert.equal(takeDeviceDraft(...identity), null);
  }
});

test('builds a stripped editor draft using the captured revision and preserves version references', () => {
  const payload = toPayload(draft({ env: [
    row('HISTORY', '', { mode: 'from', fromVersion: 2, hashed: true }),
    row('HOME_DIR', '${env:HOME}'),
  ] }));
  const stripped = draftFromEdit(payload, { expectedVersion: 7, stateRevision: 19 }, {});
  assert.equal(stripped.baseVersion, 7);
  assert.equal(stripped.baseStateRevision, 19);
  assert.equal(draftConflicts(stripped, { desiredVersion: 7, stateRevision: 20 }), true);
  assert.deepEqual(toPayload(stripped), payload);
});
