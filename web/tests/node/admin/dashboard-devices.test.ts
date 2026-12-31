import assert from 'node:assert/strict';
import { test } from 'node:test';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router';

import { testServer } from '../vite.ts';
import type { DashboardRankedDevice, DeviceMetrics } from '#src/pages/admin/dashboard/types.ts';

const empty = { calls: 0, ok: 0, nonzeroExit: 0, exceptionCalls: 0, truncated: 0, failedJobs: 0 };
function device(deviceId: string, metrics: DeviceMetrics): DashboardRankedDevice {
  return { deviceId, generation: 'gen-' + deviceId, ownerUserId: 'usr-' + deviceId, ownerDisplayName: 'QA', status: 'online', metrics };
}
const busiest = [
  device('c', { calls: 36, ok: 15, nonzeroExit: 20, exceptionCalls: 1, truncated: 0, failedJobs: 19, p95Ms: 260 }),
  device('b', { calls: 41, ok: 19, nonzeroExit: 19, exceptionCalls: 3, truncated: 0, failedJobs: 19, p95Ms: 0 }),
  device('a', { calls: 30, ok: 9, nonzeroExit: 17, exceptionCalls: 4, truncated: 0, failedJobs: 20, p95Ms: 73 }),
];
const devices = [...Array.from({ length: 18 }, (_, i) => device('idle-' + (i + 10), empty)), ...busiest];
const ids = (html: string) => [...html.matchAll(/<tr data-device-id="([^"]+)"/g)].map(match => match[1]);

test('readable accounts distinguish logins and handle missing or key-shaped names without revealing IDs', async t => {
  const vite = await testServer(t);
  const { accountLogin, distinguishAccounts } = await vite.ssrLoadModule('/src/lib/session-account.ts');
  const account = { userId: 'usr_random', username: 'local-name', proxyUsername: 'team-link' };
  assert.equal(accountLogin(account, 'builtin'), 'local-name');
  assert.equal(accountLogin(account, 'proxy_header'), 'team-link');
  assert.equal(accountLogin({ ...account, proxyUsername: '' }, 'proxy_header'), 'local-name');
  assert.equal(accountLogin({ ...account, proxyUsername: account.userId, username: account.userId }, 'proxy_header'), '');
  const labels = new Map([
    ['usr_1', 'Taylor'], ['usr_2', 'Taylor'], ['usr_3', ''], ['usr_4', ' usr_4 '],
    ['usr_6', 'QA'], ['usr_5', 'QA'], ['usr_7', 'QA (1)'], ['usr_8', '  '],
  ]);
  const logins = new Map([['usr_1', 'east'], ['usr_2', 'west'], ['usr_3', 'sam'], ['usr_4', 'pat']]);
  for (const entries of [Array.from(labels), Array.from(labels).reverse()]) {
    const names = distinguishAccounts(new Map(entries), 'Name unavailable', logins);
    assert.deepEqual(Array.from(labels.keys(), id => names.get(id)), [
      'Taylor (east)', 'Taylor (west)', 'sam', 'pat', 'QA (3)', 'QA (2)', 'QA (1)', 'Name unavailable',
    ]);
  }
});

test('device ranking compares the full window before limiting the overview', async t => {
  const vite = await testServer(t);
  const { DashboardDevices } = await vite.ssrLoadModule('/src/pages/admin/dashboard/devices.tsx');
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const client = new QueryClient();
  t.after(() => client.clear());
  for (const locale of ['zh-CN', 'en']) {
    const { default: catalog } = await vite.ssrLoadModule(`/src/locales/${locale}.ts`);
    function render(rows: DashboardRankedDevice[], sort = '', mode = 'async') {
      const url = `/admin/dashboard?rank=devices&window=24h&mode=${mode}&deviceSort=${sort}`;
      const owners = new Map(rows.map(row => {
        const label = `QA (operator-${row.deviceId})`;
        return [row.ownerUserId, { label, search: label.toLowerCase() }];
      }));
      return renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [url] },
        createElement(QueryClientProvider, { client },
          createElement(I18nProvider, { initialCatalog: { locale, catalog } }, createElement(DashboardDevices, {
            devices: rows, owners, mode, range: '24h', unattributedCalls: 7, hubCalls: mode === 'async' ? 0 : 12,
            retentionDays: 30, heading: 'Devices', failure: null, directoryNotice: null, onSelect() {},
          })))));
    }

    for (const size of [0, 3, 5, 6, 21]) {
      const html = render(devices.slice(devices.length - size));
      assert.equal(ids(html).length, Math.min(size, 5));
      assert.equal(html.includes(catalog['dashboard.viewAll']), size > 5);
      assert.equal(html.includes(catalog['dashboardDevices.empty']), !size);
      assert.equal(html.includes('data-empty-kind="devices"'), !size);
    }
    const html = render(devices);
    assert.deepEqual(ids(html), ['a', 'b', 'c', 'idle-10', 'idle-11']);
    assert.ok(html.includes(catalog['dashboardDevices.distinction']));
    assert.doesNotMatch(html, /usr-/);
    const rows = [...html.matchAll(/<tr data-device-id=.*?<\/tr>/g)].map(m => m[0]);
    assert.match(rows[0], /<code>a<\/code><\/button><span title="QA \(operator-a\)">QA \(operator-a\)<\/span>/);
    assert.match(rows[1], /<code>b<\/code><\/button><span title="QA \(operator-b\)">QA \(operator-b\)<\/span>/);
    const column = (name: string) => rows.map(row => row.match(new RegExp(`<td data-metric="${name}"[^>]*>(.*?)</td>`))![1].replace(/<[^>]*>/g, ''));
    assert.deepEqual(column('calls'), ['30', '41', '36', '0', '0']);
    assert.deepEqual(column('failedJobs'), ['20', '19', '19', '0', '0']);
    assert.deepEqual(column('exceptionCalls'), ['4', '3', '1', '0', '0']);
    assert.deepEqual(column('nonzeroExit'), ['17', '19', '20', '0', '0']);
    assert.doesNotMatch(html, /data-metric="p95Ms"/);
    const timings = render(devices, 'p95Asc');
    assert.deepEqual([...timings.matchAll(/<td data-metric="p95Ms"[^>]*>(.*?)<\/td>/g)].map(m => m[1].replace(/<[^>]*>/g, '')),
      ['0', '73', '260', '—', '—']);

    for (const [key, order] of Object.entries({
      callsDesc: 'bca', callsAsc: 'acb', failedDesc: 'abc', failedAsc: 'bca', exceptionsDesc: 'abc',
      exceptionsAsc: 'cba', nonzeroDesc: 'cba', nonzeroAsc: 'abc', p95Desc: 'cab', p95Asc: 'bac',
    })) {
      const p95 = key.startsWith('p95');
      const input = p95 ? [device('idle', empty), ...busiest] : busiest;
      assert.deepEqual(ids(render(input, key)), p95 ? [...order, 'idle'] : [...order], key);
    }
    for (const mode of ['sync', 'all']) {
      const sync = render(devices, 'failedDesc', mode);
      assert.deepEqual(ids(sync).slice(0, 3), ['b', 'c', 'a']);
      assert.doesNotMatch(sync, /data-metric="failedJobs"|value="failed(Asc|Desc)"/);
      assert.ok(sync.includes(catalog['dashboardDevices.excluded'].replace('{unattributed}', '7').replace('{hub}', '12')));
    }
  }
});
