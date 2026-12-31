import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Location, NavigateFunction } from 'react-router';

import { configOrigin, hasListEntry, parseReturnPath, policyDeviceOrigin, rememberLocation, returnToOrigin } from '#src/lib/return-navigation.ts';

test('return paths reject external, secret and search URLs and verify the configuration device', () => {
  for (const path of ['https://other.test/devices', '//other.test/devices', '/\\other.test/devices', '/tokens/secret/id',
    '/devices/token/id', '/approvals?view=history&%71=private', 'devices', null]) {
    assert.equal(parseReturnPath(path), null);
  }
  assert.deepEqual(configOrigin({ deviceOrigin: 'versions', returnTo: '/versions' }, 'a'), { kind: 'versions', path: '/versions' });
  const detail = { deviceOrigin: 'detail', returnTo: '/devices?status=online&device=a' };
  assert.deepEqual(configOrigin(detail, 'a'), { kind: 'detail', path: detail.returnTo });
  for (const state of [detail, null, { deviceOrigin: 'versions', returnTo: '/devices' },
    { deviceOrigin: 'list', returnTo: '/devices?device=b' }]) {
    assert.deepEqual(configOrigin(state, 'b'), { kind: 'list', path: '/devices' });
  }
});

test('switching policy scopes retains the original drawer, registration and filtered list', () => {
  const policyOrigin = { id: 'workstation', generation: 'original' };
  const state = { policyOrigin, policyDeviceGeneration: 'other' };
  const path = '/devices?status=online&device=workstation';
  assert.deepEqual(policyDeviceOrigin({ ...state, returnTo: path }), { kind: 'detail', path, ...policyOrigin });
  assert.deepEqual(policyDeviceOrigin({ ...state, returnTo: '/versions' }), { kind: 'versions', path: '/versions', ...policyOrigin });
  assert.deepEqual(policyDeviceOrigin({ returnTo: '/devices?status=online' }), { kind: 'list', path: '/devices?status=online' });
  for (const returnTo of ['/devices?device=other', '/devices?device=workstation&q=private', '//other.test/versions']) {
    assert.equal(policyDeviceOrigin({ ...state, returnTo }), null);
  }
  assert.equal(policyDeviceOrigin({ returnTo: path }), null);
});

test('history without Navigation API only returns through observed entries in the same module', t => {
  const history = { state: { idx: 0, key: 'default' } };
  Object.defineProperty(globalThis, 'window', { configurable: true, value: { history } });
  t.after(() => Reflect.deleteProperty(globalThis, 'window'));
  function visit(idx: number, key: string, path: string, state: object = {}): Location {
    const { pathname, search } = new URL(path, 'https://hub.test');
    const location = { pathname, search, key, state, hash: '' };
    history.state = { idx, key };
    rememberLocation(location);
    return location;
  }
  const calls: unknown[][] = [];
  const navigate = ((...args: unknown[]) => { calls.push(args); }) as NavigateFunction;
  const dashboard = '/admin/dashboard?window=24h';
  visit(0, 'default', dashboard);
  visit(1, 'device-list', '/devices?status=online');
  const detail = visit(2, 'detail', '/devices?status=online&device=a', { listEntryKey: 'device-list' });
  assert.ok(hasListEntry(detail));
  returnToOrigin(navigate, detail, dashboard);
  assert.deepEqual(calls.pop(), [-2]);
  const policy = visit(3, 'policy', '/policies', { listEntryKey: 'detail' });
  assert.equal(hasListEntry(policy), false);
  returnToOrigin(navigate, policy, dashboard);
  assert.deepEqual(calls.pop(), [dashboard, { replace: true }]);
  returnToOrigin(navigate, policy, '/devices?device=removed');
  assert.deepEqual(calls.pop(), ['/devices', { replace: true }]);
  returnToOrigin(navigate, detail, dashboard);
  assert.deepEqual(calls, [], 'a stale callback must not redirect the new page');

  visit(1, 'audit', '/admin/audit');
  const audit = visit(2, 'jobs', '/admin/audit?kind=jobs', { auditOriginKey: 'audit' });
  returnToOrigin(navigate, audit, '/admin/audit');
  assert.deepEqual(calls.pop(), [-1]);
  const other = visit(2, 'other', '/admin/audit?kind=tokens', { auditOriginKey: 'stale' });
  returnToOrigin(navigate, other, '/admin/audit');
  assert.deepEqual(calls.pop(), ['/admin/audit', { replace: true }]);

  visit(1, 'original', '/jobs?device=a');
  visit(1, 'filtered', '/jobs', { listSourceKey: 'original' });
  const selected = visit(2, 'selected', '/jobs?job=job_b', { listEntryKey: 'original' });
  assert.ok(hasListEntry(selected));
  visit(1, 'replacement', '/jobs', { listSourceKey: 'unseen' });
  assert.equal(hasListEntry(visit(2, 'selected', '/jobs?job=job_b', { listEntryKey: 'unseen' })), false);
});
