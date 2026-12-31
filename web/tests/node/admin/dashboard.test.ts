import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router';
import { QueryClient, QueryClientProvider, QueryObserver } from '@tanstack/react-query';

import { testServer } from '../vite.ts';

test('a forbidden manual refresh clears cached dashboard windows and supersedes older reads', async t => {
  const vite = await testServer(t);
  const { refreshPollingQuery } = await vite.ssrLoadModule('/src/hooks/use-polling-query.ts');
  const { queryKeys } = await vite.ssrLoadModule('/src/lib/query-keys.ts');
  const client = new QueryClient();
  const key = [...queryKeys.adminDashboard, 'window=24h&mode=async'];
  const previous = [...queryKeys.adminDashboard, 'window=startup&mode=all'];
  client.setQueryData(key, { calls: 9 });
  client.setQueryData(previous, { calls: 10 });
  client.setQueryData([...queryKeys.adminDashboard, 'origin', 'entry'], { selection: { metric: 'calls' } });
  client.setQueryData([...queryKeys.adminDashboard, 'device-rank', 'entry'], { query: 'private' });
  client.setQueryData([...queryKeys.adminDashboard, 'fleet-origin', 'entry'], { search: 'private' });
  client.setQueryData(queryKeys.devices, { devices: [] });
  const observer = new QueryObserver(client, { queryKey: key, staleTime: Infinity });
  const unsubscribe = observer.subscribe(() => {});
  t.after(() => { unsubscribe(); client.clear(); });

  const started = Promise.withResolvers<void>();
  const slow = Promise.withResolvers<Response>();
  t.mock.method(globalThis, 'fetch', async () => {
    started.resolve();
    return slow.promise;
  }, { times: 1 });
  const path = '/api/admin/dashboard?window=24h&mode=async';
  const older = refreshPollingQuery(client, key, path);
  await started.promise;
  t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 403 }));
  await assert.rejects(refreshPollingQuery(client, key, path), { status: 403 });
  slow.resolve(Response.json({ calls: 11 }));
  await older;
  assert.equal(client.getQueryData(key), undefined);
  assert.equal(client.getQueryData(previous), undefined);
  assert.equal(client.getQueryCache().findAll({ queryKey: queryKeys.adminDashboard }).length, 1);
  assert.deepEqual(client.getQueryData(queryKeys.devices), { devices: [] });
});

test('device comparisons, exact audit scope and fail-closed registration changes', async t => {
  const vite = await testServer(t);
  const { DashboardPage } = await vite.ssrLoadModule('/src/pages/admin/dashboard/index.tsx');
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { queryKeys } = await vite.ssrLoadModule('/src/lib/query-keys.ts');
  const { SessionContext } = await vite.ssrLoadModule('/src/lib/session-account.ts');
  const query = 'window=24h&mode=async';
  const selected = { deviceId: 'alpha', ownerUserId: 'owner-A', generation: 'reg_1' };
  const scope = 'device=alpha&userId=owner-A&generation=reg_1';
  const listKey = [...queryKeys.adminDashboard, query + '&devices=true'];
  const deviceKey = [...queryKeys.adminDashboard, query + '&devices=true&' + scope];
  const client = new QueryClient();
  t.after(() => client.clear());
  const finishedFrom = '2026-12-10T00:00:00.123456789Z';
  const finishedTo = '2026-12-11T00:00:00.123456789Z';
  const time = (i: number) => new Date(Date.parse(finishedFrom) + i * 3600000).toISOString().replace('.123Z', '.123456789Z');
  const history = {
    finishedFrom, finishedTo, buckets: Array.from({ length: 24 }, (_, i) => ({
      from: time(i), to: time(i + 1), calls: i === 0 ? 20 : null, exceptionCalls: i === 0 ? 1 : null,
    })),
  };
  const totals = { calls: 20, ok: 0, nonzeroExit: 19, exceptionCalls: 1, truncated: 7, p95Ms: 120 };
  const devices = [
    { ...selected, ownerDisplayName: 'Taylor', status: 'online' },
    { deviceId: 'beta', ownerUserId: 'owner-B', generation: 'reg_2', ownerDisplayName: 'Taylor', status: 'offline' },
    { deviceId: 'gamma', ownerUserId: 'owner-C', generation: 'reg_3', ownerDisplayName: '', status: 'disabled' },
  ];
  const stats = { selected, devices, hubCalls: 0, unattributedCalls: 0 };
  const snapshot = {
    deviceStatsAvailable: true, retentionDays: 30, deviceStats: stats,
    sampledAt: finishedTo, processStartedAt: finishedFrom, version: 'sample', paused: false, maxMemoryRatio: 0.5,
    totalDevices: 3, onlineDevices: 1, offlineDevices: 1, disabledDevices: 1, exceptionCalls: 1,
    activeJobs: 0, activeCalls: 0, orphanedJobs: 0, pendingSync: 0, pendingAsync: 0, pendingResults: 0,
    history, totals, jobs: [{ status: 'failed', completions: 20, p95Ms: 120 }],
    tools: [{ ...totals, name: 'run_command', hub: false, executorTimeout: 1, executorCancelled: 0,
      platformFailure: 0, other: 0, unclassified: 0 }],
  };
  const rankedDevices = devices.map((row, i) => ({ ...row, metrics: { ...totals, failedJobs: i === 0 ? 20 : 19 } }));
  client.setQueryData(queryKeys.adminUsers, { users: [
    { userId: 'owner-A', username: 'alice', proxyUsername: 'east', displayName: 'Taylor' },
    { userId: 'owner-B', username: 'bob', proxyUsername: 'west', displayName: 'Taylor' },
    { userId: 'owner-C', username: '', proxyUsername: '', displayName: 'owner-C' },
  ] });
  client.setQueryData(listKey, {
    ...snapshot, jobs: [{ status: 'failed', completions: 58 }],
    deviceStats: { devices: rankedDevices, hubCalls: 0, unattributedCalls: 0 },
  });
  for (const locale of ['zh-CN', 'en']) {
    const { default: catalog } = await vite.ssrLoadModule(`/src/locales/${locale}.ts`);
    function render(search = query + '&' + scope) {
      return renderToStaticMarkup(createElement(
        MemoryRouter, { initialEntries: ['/admin/dashboard?' + search] },
        createElement(QueryClientProvider, { client },
          createElement(I18nProvider, { initialCatalog: { locale, catalog } },
            createElement(SessionContext.Provider, { value: { devices: [], authMode: 'proxy_header' } }, createElement(DashboardPage)))),
      ));
    }
    const ranked = render(query + '&rank=devices');
    assert.ok(ranked.includes(catalog['dashboard.byDevice']) && ranked.includes(catalog['dashboard.byTool']));
    assert.match(ranked, /data-device-id="alpha"[^>]*>.*?data-metric="failedJobs"[^>]*>.*?20<\/td>/);
    assert.ok(ranked.includes('Taylor (east)') && ranked.includes('Taylor (west)') && ranked.includes(catalog['adminAudit.ownerUnavailable']));
    assert.doesNotMatch(ranked, /owner-[ABC]/);
    for (const status of ['all', 'online', 'offline', 'disabled']) assert.ok(ranked.includes(`data-fleet="${status}"`));
    client.setQueryData(deviceKey, snapshot);
    const detail = render();
    assert.ok(detail.includes('dashboard-device-scope') && detail.includes('Taylor (east)'));
    assert.ok(detail.includes(catalog['dashboard.viewDeviceRanking']));
    assert.ok(detail.includes('dashboard-total">20</strong>') && detail.includes('>19</strong><span>95%</span>'));
    assert.ok(detail.includes('<code>run_command</code>') && !detail.includes('dashboard-overall'));
    assert.ok(render(query + '&' + scope + '&sort=p95Desc').includes('<td>20</td><td>120</td>'));
    assert.ok(detail.includes(`href="/admin/audit?kind=jobs&amp;mode=async&amp;status=failed&amp;finishedFrom=${encodeURIComponent(finishedFrom)}&amp;finishedTo=${encodeURIComponent(finishedTo)}&amp;userId=owner-A&amp;device=alpha&amp;generation=reg_1"`));
    assert.ok(!detail.includes('href="/jobs') && !detail.includes('href="/admin/audit?kind=jobs&amp;mode=async&amp;status=failed"'));
    for (const invalid of [
      'device=alpha', query + '&device=alpha&userId=owner-A', query + '&' + scope + '&device=beta',
      query + '&' + scope + '&includeHub=true', 'window=startup&' + scope, query + '&' + scope + '&mode=all',
      query + '&device=../outside&userId=owner-A&generation=reg_1',
    ]) {
      const html = render(invalid);
      assert.ok(html.includes(catalog['dashboard.deviceInvalid']) && html.includes(catalog['dashboard.openDeviceRanking']) &&
        !html.includes('dashboard-total'));
    }
    for (const invalid of [
      { deviceStatsAvailable: false }, { deviceStats: null }, { history: null }, { totals: null },
      { history: { ...history, buckets: [] } }, { history: { ...history, finishedFrom: finishedTo } },
      { deviceStats: { ...stats, selected: null } },
      { deviceStats: { ...stats, selected: { ...selected, ownerUserId: 'owner-B' } } },
      { deviceStats: { ...stats, selected: { ...selected, generation: 'reg_2' } } },
      { deviceStats: { ...stats, devices: [{ ...devices[0], generation: 'reg_2' }] } },
      { deviceStats: { ...stats, hubCalls: 1 } }, { deviceStats: { ...stats, unattributedCalls: 1 } },
      { tools: [{ ...snapshot.tools[0], hub: true }] },
    ]) {
      client.setQueryData(deviceKey, { ...snapshot, ...invalid });
      const html = render();
      assert.ok(html.includes(catalog['dashboard.deviceUnconfirmed']));
      assert.doesNotMatch(html, /dashboard-(total|device-scope|drilldown)|run_command|Taylor/);
    }
    client.setQueryData(deviceKey, {
      ...snapshot, totals: { calls: 0, ok: 0, nonzeroExit: 0, exceptionCalls: 0, truncated: 0 }, tools: [], jobs: [],
      history: { ...history, buckets: history.buckets.map(bucket => ({ ...bucket, calls: null, exceptionCalls: null })) },
    });
    const empty = render();
    assert.ok(empty.includes(catalog['dashboard.empty']) && !empty.includes('href="/jobs'));
    assert.ok(!empty.includes('dashboard-drilldown') && !empty.includes('dashboard-cell'));
  }
});

test('dashboard shows live metrics, selected window, P95 and scoped drill-downs in both languages', async t => {
  const vite = await testServer(t);
  const { DashboardPage } = await vite.ssrLoadModule('/src/pages/admin/dashboard/index.tsx');
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { queryKeys } = await vite.ssrLoadModule('/src/lib/query-keys.ts');
  const { SessionContext } = await vite.ssrLoadModule('/src/lib/session-account.ts');
  const client = new QueryClient();
  const session = { devices: [{ id: 'pc', online: true }, { id: 'nas', online: false }] };
  const live = {
    sampledAt: '2026-12-11T00:00:00Z', processStartedAt: '2026-12-10T00:00:00Z', version: 'rc25',
    onlineDevices: 1, paused: true, maxMemoryRatio: 0.8, pendingSync: 2, pendingAsync: 3,
    activeCalls: 4, activeJobs: 5, orphanedJobs: 1, platformFailureCalls: 3, exceptionCalls: 25, pendingResults: 2,
  };
  const tool = {
    hub: false, calls: 28, truncated: 1, ok: 1, nonzeroExit: 2, platformFailure: 3,
    unclassified: 4, executorTimeout: 5, executorCancelled: 6, other: 7,
  };
  const jobs = [
    { status: 'approval_timeout', completions: 2 },
    { status: 'denied', completions: 5 },
    { status: 'failed', completions: 4, p95Ms: 1234 },
    { status: 'succeeded', completions: 9, p95Ms: 0 },
  ];
  const clean = {
    name: 'read_file', hub: false, calls: 1, truncated: 0, ok: 1, nonzeroExit: 0, platformFailure: 0,
    unclassified: 0, executorTimeout: 0, executorCancelled: 0, other: 0,
  };
  const day = {
    finishedFrom: '2026-12-10T00:00:00.123456789Z',
    finishedTo: '2026-12-11T00:00:00.123456789Z',
    buckets: Array.from({ length: 24 }, (_, i) => ({
      from: `2026-12-10T${String(i).padStart(2, '0')}:00:00.123456789Z`,
      to: i === 23 ? '2026-12-11T00:00:00.123456789Z' : `2026-12-10T${String(i + 1).padStart(2, '0')}:00:00.123456789Z`,
      calls: i === 4 ? 1 : null, exceptionCalls: i === 4 ? 1 : null,
    })),
  };
  client.setQueryData([...queryKeys.adminDashboard, 'window=startup&mode=all'], {
    ...live, exceptionCalls: 75, platformFailureCalls: 9,
    tools: [
      { ...tool, name: 'finite', p95UpperMs: 120_000 },
      { ...tool, name: 'overflow', p95Overflow: true, p95MaxBucketMs: 180_000 },
      { ...tool, name: 'no_samples' },
    ],
    jobs,
  });
  client.setQueryData([...queryKeys.adminDashboard, 'window=24h&mode=sync&includeHub=true'], {
    ...live, paused: false, maxMemoryRatio: 0.79,
    tools: [{ ...tool, name: 'ping', hub: true, p95Ms: 12 }], jobs: [],
  });
  client.setQueryData([...queryKeys.adminDashboard, 'window=7d&mode=async'], {
    ...live, tools: [{ ...tool, name: 'run_command', p95Ms: 567 }], jobs,
  });
  client.setQueryData([...queryKeys.adminDashboard, 'window=24h&mode=async'], {
    ...live, totalDevices: 9, offlineDevices: 5, disabledDevices: 3, exceptionCalls: 1, platformFailureCalls: 0, pendingResults: 0,
    totals: { calls: 1, ok: 0, nonzeroExit: 0, exceptionCalls: 1, truncated: 1, p95Ms: 0 },
    authStats: [{ authType: 'oauth', calls: 1, ok: 0, nonzeroExit: 0, truncated: 1, executorTimeout: 1,
      platformFailure: 0, executorCancelled: 0, unclassified: 0, other: 0, p95Ms: 0 }],
    history: day, tools: [{ ...clean, ok: 0, executorTimeout: 1, truncated: 1, p95Ms: 0 }], jobs: [{ status: 'failed', completions: 1 }],
  });
  client.setQueryData([...queryKeys.adminDashboard, 'window=startup&mode=async'], {
    ...live, exceptionCalls: 0, platformFailureCalls: 0, tools: [{ ...clean, p95UpperMs: 5 }],
    jobs: [{ status: 'succeeded', completions: 1, p95UpperMs: 120_000 }],
  });
  client.setQueryData([...queryKeys.adminDashboard, 'window=7d&mode=all'], {
    ...live, version: 'hub/v1.0.0-rc26', platformFailureCalls: 0, exceptionCalls: 0, pendingResults: 0, tools: [], jobs: [],
  });

  for (const locale of ['zh-CN', 'en']) {
    const { default: catalog } = await vite.ssrLoadModule(`/src/locales/${locale}.ts`);
    function render(search = '') {
      return renderToStaticMarkup(createElement(
        MemoryRouter,
        { initialEntries: ['/admin/dashboard' + search] },
        createElement(
          QueryClientProvider,
          { client },
          createElement(I18nProvider, { initialCatalog: { locale, catalog } },
            createElement(SessionContext.Provider, { value: session }, createElement(DashboardPage))),
        ),
      ));
    }
    const html = render();
    const waiting = render('?window=7d&mode=sync');
    assert.match(waiting, /class="dashboard-placeholder loading-delay" aria-hidden="true"/);
    assert.ok(waiting.includes('aria-busy="true"') && waiting.includes(catalog['common.loading']) && !waiting.includes('data-empty-kind'));
    assert.ok(waiting.includes('class="dashboard-history" aria-hidden="true"') && !waiting.includes(catalog['dashboard.topIssues']));
    const stats = [...html.matchAll(/<div class="dashboard-stat".*?<\/div>/g)].map(match => match[0]);
    assert.equal(stats.length, 4);
    assert.match(stats[0], /<dd>1<\/dd>/);
    assert.ok(stats[0].includes(catalog['dashboard.onlineDevices']) && !stats[0].includes(catalog['dashboard.totalDevices']));
    assert.ok(html.includes(catalog['dashboard.devicesUnavailable']) && !stats[0].includes(catalog['dashboard.devicesUnavailable']));
    assert.ok(html.includes('href="/devices?status=offline"') && !stats[0].includes('href='));
    assert.match(stats[1], /href="\/admin\/audit\?kind=approvals"[^>]*>5 /);
    assert.match(stats[2], /<dd>9<\/dd>.*<a .*href="\/admin\/audit\?kind=jobs&amp;mode=async&amp;status=orphaned"/);
    assert.match(stats[3], /data-alert="true".*<dd>2<\/dd><dd class="dashboard-stat-detail">/);
    assert.ok(html.includes('<strong class="dashboard-total">84</strong>'));
    assert.ok(html.includes('<strong>75</strong><span>89.29%</span>'));
    assert.ok(html.includes(catalog['dashboard.p95Unavailable']));
    assert.ok(html.includes(catalog['dashboard.topIssues']) && !html.includes('class="dashboard-history"'));
    assert.ok(stats[3].includes('href="/devices"'));
    assert.ok(html.includes('href="/admin/maintenance"'));
    assert.ok(!html.includes('Hub rc25') && html.includes('80%'));
    assert.ok(!html.includes(catalog['dashboard.jobStatuses']));
    assert.equal(html.match(/<th scope="col">/g)?.length, 6);
    assert.doesNotMatch(html, /dashboard-overall|<td>120,000<\/td>/);
    assert.match(html, /<code>finite<\/code><\/th><td><span class="dashboard-cell"[^>]*><\/span>28<\/td><td>1<\/td><td>2<\/td><td><div class="dashboard-breakdown">[\s\S]*?<\/div>25<\/div><\/td>/);
    const timing = render('?sort=p95Asc');
    assert.ok(timing.includes('<td>120,000</td>'));
    assert.ok(timing.includes(locale === 'zh-CN' ? '&gt;180 秒' : '&gt;180 s'));
    assert.ok(timing.includes(`<td>${catalog['dashboard.noSample']}</td>`));
    assert.ok(timing.includes(catalog['dashboard.p95Upper']));
    const summaries = [...timing.matchAll(/<summary>(.*?)<\/summary>/g)].map(match => match[1]);
    assert.match(summaries[0], /finite.*>28<\/span>.*>25<\/span>.*>120,000<\/span>/);
    assert.ok(summaries[2].includes(catalog['dashboard.noSample']));
    for (const key of ['ok', 'nonzeroExit', 'platformFailure', 'unclassified', 'executorTimeout', 'executorCancelled', 'other'] as const) {
      assert.ok(html.includes(`<dt>${catalog['dashboard.' + key]}</dt><dd>${tool[key]}</dd>`));
    }

    const sync = render('?window=24h&mode=sync&includeHub=true&sort=p95Asc');
    assert.ok(sync.includes('<code>ping</code>') && sync.includes(catalog['execution.controlPlane']));
    assert.ok(sync.includes('<td>12</td>') && sync.includes(catalog['dashboard.p95Short']));
    assert.ok(!sync.includes('href="/admin/maintenance"') && !sync.includes('79%'));
    assert.ok(sync.includes(catalog['dashboard.historyUnavailable']) && !sync.includes('role="radiogroup"'));
    assert.ok(sync.includes(catalog['dashboard.exceptionsDesc']) && sync.includes(catalog['dashboard.exceptionsAsc']));

    const asyncJobs = render('?mode=async&window=7d&includeHub=true&sort=p95Asc');
    assert.match(asyncJobs, /type="checkbox"[^>]*disabled=""/);
    assert.ok(asyncJobs.includes(catalog['dashboard.jobStatuses']));
    for (const status of ['approval_timeout', 'denied', 'failed']) {
      assert.ok(asyncJobs.includes(`href="/admin/audit?kind=jobs&amp;mode=async&amp;status=${status}"`));
    }
    assert.ok(asyncJobs.includes(`>${catalog['dashboard.auditStatus']}</a>`));
    assert.ok(asyncJobs.includes('<td>4</td><td>1,234</td>'));
    assert.ok(asyncJobs.includes(`<th scope="row">${catalog['jobs.status.succeeded']}</th><td>9</td><td>0</td>`));
    assert.ok(asyncJobs.includes(catalog['dashboard.legacyAudit']) && !asyncJobs.includes('finishedFrom='));
    assert.ok(asyncJobs.includes(`${catalog['dashboard.timing.async']} · ${catalog['dashboard.measured']}`));

    const timeout = render('?window=24h&mode=async');
    assert.ok(timeout.includes(`${catalog['dashboard.pendingResults']}</dt><dd>0</dd>`));
    assert.ok(timeout.includes(`${catalog['dashboard.totalDevices']}</dt><dd>9</dd>`));
    for (const [key, count] of [['online', 1], ['offline', 5], ['disabled', 3]]) {
      assert.ok(timeout.includes(`${catalog['dashboard.' + key]} <b>${count}</b>`));
    }
    assert.ok(timeout.includes('<strong>1</strong><span>100%</span>'));
    assert.ok(timeout.includes('<strong class="dashboard-total">1</strong>'));
    assert.ok(timeout.includes(`${catalog['dashboard.truncated']} <strong>1</strong>`));
    assert.ok(timeout.includes(catalog['dashboard.historyHint']));
    assert.equal(timeout.match(/role="radio"/g)?.length, 24);
    assert.equal(timeout.match(/data-empty="true"/g)?.length, 23);
    assert.ok(!timeout.includes(catalog['dashboard.historyUnavailable']) && !timeout.includes(catalog['dashboard.p95Unavailable']));
    assert.ok(timeout.includes(`href="/admin/audit?kind=jobs&amp;mode=async&amp;status=failed&amp;finishedFrom=${encodeURIComponent(day.finishedFrom)}&amp;finishedTo=${encodeURIComponent(day.finishedTo)}"`));
    assert.ok(timeout.includes(`>${catalog['dashboard.auditWindow']}</a>`));
    assert.ok(timeout.includes(`<dt>${catalog['dashboard.executorTimeout']}</dt><dd>1</dd>`));
    const auth = render('?mode=async&rank=auth');
    assert.ok(auth.includes(catalog['dashboard.byAuth']) && auth.includes(catalog['dashboard.sortAuth']));
    assert.ok(auth.includes('<code>OAuth</code>') && !auth.includes('<code>read_file</code>'));
    assert.ok(auth.includes('class="dashboard-history"') && !auth.includes('dashboard-overall'));
    const unavailable = render('?window=7d&mode=async&rank=auth');
    assert.ok(unavailable.includes(catalog['dashboard.authUnavailable']) && !unavailable.includes('dashboard-tools-table'));

    const queued = render('?mode=async&sort=p95Asc');
    assert.ok(queued.includes(`${catalog['dashboard.pendingResults']}</dt><dd>2</dd>`));
    assert.ok(queued.includes(catalog['dashboard.none']));
    assert.ok(queued.includes(`${catalog['dashboard.timing.async']} · ${catalog['dashboard.histogram']}`));
    assert.ok(queued.includes(catalog['dashboard.timingJobs']) && queued.includes(catalog['dashboard.startupAudit']));
    assert.ok(!queued.includes('finishedFrom=') && queued.includes(`>${catalog['dashboard.auditStatus']}</a>`));
    assert.match(queued, /read_file.*<td>5<\/td>.*dashboard-jobs-table.*<td>120,000<\/td>/s);

    const empty = render('?window=7d');
    assert.ok(!empty.includes('hub/v1.0.0-rc26'));
    assert.ok(empty.includes('<strong class="dashboard-total">0</strong>'));
    assert.doesNotMatch(empty, /<strong>0<\/strong><span>[\d.]+%<\/span>/);
    assert.ok(empty.includes(catalog['dashboard.empty']));
    assert.equal(empty.match(/data-empty-kind="tools"/g)?.length, 1);
    assert.ok(empty.includes('href="/jobs?mode=all"'));
    assert.ok(empty.includes('<thead>') && empty.includes('<tbody></tbody>'));
    assert.ok(empty.includes(catalog['dashboard.sortTools']));
  }
});
