// Run against local Vite with playwright-cli run-code --filename=tests/browser/admin/dashboard-devices.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const dashboard = origin + '/admin/dashboard';
  const overview = dashboard + '?window=24h&mode=async';
  const owners = [
    { userId: 'usr_' + 'a'.repeat(32), username: 'backup-a', proxyUsername: 'team-east', displayName: 'Orchard' },
    { userId: 'usr_' + 'b'.repeat(32), username: 'backup-b', proxyUsername: 'team-west', displayName: 'Orchard' },
  ];
  const target = { device: 'alpha-ci', userId: owners[0].userId, generation: 'gen-a' };
  const single = overview + '&' + new URLSearchParams(target);
  const finishedTo = '2026-12-21T08:00:00.123456789Z';
  const finishedFrom = '2026-12-20T08:00:00.123456789Z';
  const createdAt = '2026-12-19T00:00:00Z';
  const devices = ['alpha-ci', 'bravo-ci', 'charlie-ci', ...Array.from({ length: 10 }, (_, i) => 'archive-' + (i + 10))]
    .map((deviceId, i) => ({
      deviceId, ownerUserId: owners[i % 2].userId, generation: i ? 'gen-' + i : 'gen-a',
      ownerDisplayName: owners[i % 2].displayName,
      status: i < 5 ? 'online' : i === 12 ? 'disabled' : 'offline',
    }));
  const empty = { calls: 0, ok: 0, nonzeroExit: 0, exceptionCalls: 0, truncated: 0, failedJobs: 0 };
  const metrics = [
    { calls: 30, ok: 9, nonzeroExit: 20, exceptionCalls: 1, truncated: 0, failedJobs: 20, p95Ms: 73 },
    { calls: 41, ok: 19, nonzeroExit: 19, exceptionCalls: 3, truncated: 0, failedJobs: 19, p95Ms: 0 },
    { calls: 36, ok: 17, nonzeroExit: 19, exceptionCalls: 0, truncated: 0, failedJobs: 19, p95Ms: 260 },
  ];
  const jobs = Array.from({ length: 20 }, (_, i) => ({
    id: 'job_' + i, deviceId: target.device, ownerUserId: target.userId, ownerDisplayName: devices[0].ownerDisplayName,
    status: 'failed', mode: 'async', clientName: 'Test', clientId: 'c', grantId: 'g', toolName: 'run_command',
    timeoutSeconds: 30, execMs: 73, createdAt, finishedAt: finishedTo,
  }));
  const outcomes = (calls, nonzeroExit, platformFailure, p95Ms) => ({
    calls, ok: calls - nonzeroExit - platformFailure, nonzeroExit, platformFailure, p95Ms,
    executorCancelled: 0, executorTimeout: 0, unclassified: 0, other: 0, truncated: 0,
  });
  const tool = (name, calls, nonzeroExit, platformFailure, p95Ms, hub = false) => ({
    name, hub, ...outcomes(calls, nonzeroExit, platformFailure, p95Ms),
  });
  const errors = [], audits = [], queries = [], reports = [];
  let response = 'ok';
  let directoryStatus = 200;
  async function mock(route) {
    const request = route.request();
    const { pathname, searchParams } = new URL(request.url());
    const json = value => route.fulfill({ json: value });
    const problem = (status, code) => route.fulfill({ status, contentType: 'application/problem+json', json: { code } });
    if (request.method() !== 'GET') {
      errors.push('Unexpected write ' + pathname);
      return problem(405, 'invalid_request');
    }
    if (pathname === '/api/session') return json({
      authScope: 'd'.repeat(43), role: 'admin', userId: 'admin', authMode: 'proxy_header', authMethod: 'proxy_header',
      pendingApprovalCount: 0, devices: [{ id: 'my-laptop', online: false }],
    });
    if (pathname === '/api/session/probe') return json({ eventStreamLimit: false });
    if (pathname === '/api/admin/users') return directoryStatus === 200 ? json({ users: owners }) : problem(directoryStatus, 'unavailable');
    if (pathname === '/api/admin/audit/devices') return json({ devices: [] });
    const p = Object.fromEntries(searchParams);
    if (pathname === '/api/admin/audit/jobs') {
      audits.push(p);
      return json({ page: 1, total: jobs.length, finishedFrom, finishedTo, generation: target.generation, jobs });
    }
    if (pathname !== '/api/admin/dashboard') {
      errors.push('Unexpected endpoint ' + pathname);
      return problem(404, 'not_found');
    }
    queries.push(p);
    if (response === 'denied') return problem(403, 'forbidden');
    if (response === 'unavailable') return problem(503, 'request_failed');
    if (response === 'replaced') return problem(409, 'device_changed');
    const requested = devices.find(d => d.deviceId === p.device);
    if (p.device && (p.devices !== 'true' || !requested || requested.ownerUserId !== p.userId ||
      requested.generation !== p.generation || p.includeHub || p.window === 'startup')) {
      errors.push('Invalid device scope ' + searchParams);
      return problem(400, 'invalid_request');
    }
    const device = response === 'legacy' ? undefined : requested;
    const startup = p.window === 'startup';
    const hubCalls = p.includeHub === 'true' ? 12 : 0;
    const unattributedCalls = hubCalls ? 3 : 0;
    const noSamples = device && (device.deviceId.startsWith('archive-') || p.mode === 'sync');
    const singleGroup = response === 'singleGroup';
    const totals = noSamples ? empty : device || singleGroup ? metrics[0] : {
      calls: 107 + hubCalls + unattributedCalls, ok: 45 + hubCalls + unattributedCalls,
      nonzeroExit: 58, exceptionCalls: 4, truncated: 0, p95Ms: 260,
    };
    const tools = noSamples ? [] : singleGroup ? [tool('run_command', 30, 20, 1, 73)]
      : [tool('run_command', 24, 20, 1, 73), tool('read_file', 6, 0, 0, 0)];
    if (!device && !singleGroup) tools.push(tool('export_data', 77 + unattributedCalls, 38, 3, 260));
    if (hubCalls) tools.push(tool('list_devices', hubCalls, 0, 0, 0, true));
    const authStats = noSamples ? [] : singleGroup ? [{ authType: 'oauth', ...outcomes(30, 20, 1, 73) }] : [
      { authType: 'oauth', ...outcomes(24, 20, 1, 73) },
      { authType: 'pat', ...outcomes(totals.calls - 24, totals.nonzeroExit - 20, totals.exceptionCalls - 1, device ? 0 : 260) },
    ];
    const size = p.window === '7d' ? 7 : 24;
    const step = size === 7 ? 86400000 : 3600000;
    const time = i => new Date(Date.parse(finishedTo) + (i - size) * step).toISOString().replace('.123Z', '.123456789Z');
    const buckets = Array.from({ length: size }, (_, i) => ({
      from: time(i), to: time(i + 1),
      calls: i === 0 || noSamples ? null : i === 4 ? totals.calls : 0,
      exceptionCalls: i === 0 || noSamples ? null : i === 4 ? totals.exceptionCalls : 0,
    }));
    const stats = {
      devices: devices.map((d, i) => device || startup ? d : { ...d, metrics: i < metrics.length ? metrics[i] : empty }),
      hubCalls, unattributedCalls,
    };
    if (device && response !== 'unconfirmed') stats.selected = {
      deviceId: response === 'wrongDevice' ? 'bravo-ci' : device.deviceId,
      ownerUserId: response === 'wrongOwner' ? owners[1].userId : device.ownerUserId,
      generation: response === 'wrongGeneration' ? 'replacement' : device.generation,
    };
    if (response === 'hubLeak') stats.hubCalls = 1;
    if (singleGroup) stats.devices = stats.devices.slice(0, 1);
    if (response === 'hubTool') tools.push(tool('list_devices', 1, 0, 0, 0, true));
    if (response === 'missingRegistration') stats.devices = stats.devices.slice(1);
    return json({
      sampledAt: finishedTo, processStartedAt: createdAt, version: 'v1.0', paused: false, maxMemoryRatio: 0.25,
      ...singleGroup ? { totalDevices: 1, onlineDevices: 1, offlineDevices: 0, disabledDevices: 0 }
        : { totalDevices: 13, onlineDevices: 5, offlineDevices: 7, disabledDevices: 1 },
      pendingAsync: 0, pendingSync: 0, activeJobs: 0, activeCalls: 0, orphanedJobs: 0, pendingResults: 0,
      totals, exceptionCalls: totals.exceptionCalls, tools,
      jobs: p.mode === 'async' && !noSamples ? [
        { status: 'succeeded', completions: totals.ok, p95Ms: 0 },
        { status: 'failed', completions: totals.nonzeroExit, p95Ms: 73 },
        { status: 'cancelled', completions: totals.exceptionCalls, p95Ms: 0 },
      ] : [],
      ...!startup && response !== 'noHistory' && { history: { finishedFrom: time(0), finishedTo, buckets } },
      ...!startup && response !== 'legacy' && { authStats },
      ...response !== 'legacy' && { deviceStatsAvailable: true, retentionDays: 30, ...p.devices && { deviceStats: stats } },
    });
  }

  for (const [width, height, locale, colorScheme] of [
    [1440, 900, 'zh-CN', 'light'], [390, 844, 'zh-CN', 'dark'], [320, 640, 'en', 'light'], [1440, 900, 'en', 'dark'],
  ]) {
    owners[0].proxyUsername = width < 500 ? 'team-east-account-for-the-distributed-operations-group' : 'team-east';
    const eastName = 'Orchard (' + owners[0].proxyUsername + ')';
    const context = await page.context().browser().newContext({
      viewport: { width, height }, colorScheme, reducedMotion: 'reduce', hasTouch: width < 500,
    });
    const tab = await context.newPage();
    tab.setDefaultTimeout(5000);
    tab.on('pageerror', error => errors.push(error.message));
    const label = (zh, en) => locale === 'zh-CN' ? zh : en;
    const check = (ok, reason) => { if (!ok) throw new Error(reason); };
    const button = name => tab.getByRole('button', { name, exact: true });
    const total = value => tab.locator('.dashboard-total').getByText(String(value), { exact: true }).waitFor();
    const byDevice = button(label('按设备', 'By device'));
    const byAuth = button(label('按认证', 'By auth'));
    const byTool = button(label('按工具', 'By tool'));
    const groups = tab.locator('.dashboard-tools-table:visible tbody code, .dashboard-tools-compact:visible summary code');
    const scope = tab.locator('.dashboard-device-scope');
    const backToRank = scope.getByRole('button', { name: label('返回设备排行', 'Back to device ranking'), exact: true });
    const viewRank = button(label('查看设备排行', 'View device ranking'));
    const dialog = tab.getByRole('dialog');
    const list = '.dashboard-device-table tbody tr[data-device-id]';
    const preview = tab.locator(list);
    const rows = dialog.locator(list);
    const sort = tab.locator('select.dashboard-device-sort:visible');
    const search = dialog.getByRole('searchbox');
    const next = dialog.locator('.dashboard-page-controls button').last();
    const drill = tab.locator('.dashboard-drilldown[href*="status=failed"]');
    const active = tab.locator('.dashboard-bars [aria-checked=true]');
    const scroll = () => tab.locator('main [data-page-scroll]').evaluate(el => el.scrollTop);
    const frames = () => tab.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const focused = control => control.evaluate(el => document.activeElement === el);
    const readOwner = async row => {
      const before = tab.url(), count = queries.length;
      const owner = row.locator('.dashboard-ranked-device > span');
      if (width < 500) await owner.tap();
      else await owner.click();
      await frames();
      check(tab.url() === before && !await scope.count() && await row.isVisible() && queries.length === count,
        'A read-only owner opened device statistics');
    };
    const fits = async () => {
      const overflow = await tab.locator('main, [data-page-scroll], .dashboard-device-scope, .dashboard-device-table, ' +
        '.dashboard-rank-toggle, .dashboard-section, .modal-header, .modal-body, .modal-footer, .dashboard-page-controls')
        .evaluateAll(nodes => nodes.filter(n => n.scrollWidth > n.clientWidth + 1).map(n => n.className));
      check(!overflow.length, 'Horizontal overflow in ' + overflow.join(', '));
    };
    const privateSearch = async () => {
      const record = await tab.evaluate(() => JSON.stringify([location.href, history.state,
        navigation.entries().map(entry => [entry.url, entry.getState()])]));
      check(!/orchard|team-east|team-west|chive-19|private-probe/i.test(record) && !queries.some(p => 'q' in p),
        'Local search leaked into a navigation entry or request');
    };
    try {
      await tab.addInitScript(locale => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', 'system');
        window.EventSource = class extends EventTarget { close() {} };
      }, locale);
      await tab.route('**/api/**', mock);
      await tab.goto(dashboard + '?mode=async');
      await total(107);
      await tab.locator('html[lang="' + locale + '"][data-theme="' + colorScheme + '"]').waitFor();
      check(await tab.locator('.dashboard-rank-toggle button[aria-pressed=true]').innerText() === label('按工具', 'By tool'),
        'Device and tool rankings do not share the same switch');
      await byDevice.click();
      await preview.first().getByText(eastName).waitFor();
      check(queries.at(-1).window === '24h' && queries.at(-1).devices === 'true' && new URL(tab.url()).searchParams.get('window') === '24h',
        'Startup did not show devices in one click');
      const inView = el => {
        const viewport = el.closest('[data-page-scroll]').getBoundingClientRect();
        const rect = el.getBoundingClientRect();
        return rect.top >= viewport.top && rect.bottom <= viewport.bottom;
      };
      check(await focused(byDevice) && await preview.first().getByRole('button').evaluate(inView),
        'Opening history moved the device ranking out of view or lost keyboard focus');
      if (width < 500) await tab.getByRole('combobox', { name: label('统计时间范围', 'Time window') }).selectOption('startup');
      else await button(label('本次启动', 'Since startup')).click();
      await groups.first().getByText('export_data').waitFor();
      await byAuth.click();
      await groups.first().getByText('PAT', { exact: true }).waitFor();
      check(queries.at(-1).window === '24h' && new URL(tab.url()).searchParams.get('rank') === 'auth' &&
        await focused(byAuth) && await groups.first().evaluate(inView), 'Startup did not show authentication methods in one click');
      check((await groups.allInnerTexts()).join() === 'PAT,OAuth' && !await tab.locator('.dashboard-overall').count(),
        'Authentication methods did not use the scoped counts or showed latency by default');
      await fits();
      await byTool.click();
      await groups.first().getByText('export_data').waitFor();
      await byDevice.click();
      await preview.first().waitFor();
      check(!await preview.locator('[data-metric=p95Ms]').count(), 'Device overview showed latency by default');
      await preview.first().getByText(eastName).waitFor();
      await preview.nth(1).getByText('Orchard (team-west)').waitFor();
      check(!/usr_|backup-/.test((await preview.allInnerTexts()).join()) && !await preview.locator('[aria-label*="usr_"]').count() &&
        (await preview.first().getByRole('button').getAttribute('aria-label')).includes(eastName),
        'The ranking or screen-reader label exposed an internal key instead of a readable login');
      check(await preview.locator('.dashboard-ranked-device > span').evaluateAll(names => names.every(el => el.scrollWidth <= el.clientWidth + 1)),
        'A duplicate owner lost the distinguishing login at ' + width);
      await readOwner(preview.first());
      check(await preview.count() === 5 && await sort.inputValue() === 'failedDesc', 'Missing five-device failure ranking');
      check((await preview.locator('td[data-metric=failedJobs]').allInnerTexts()).slice(0, 3).join() === '20,19,19',
        'Failures reported from a partial audit page');
      for (const [order, id, key, value] of [
        ['failedDesc', 'alpha-ci', 'failedJobs', '20'], ['callsDesc', 'bravo-ci', 'calls', '41'],
        ['exceptionsDesc', 'bravo-ci', 'exceptionCalls', '3'], ['nonzeroDesc', 'alpha-ci', 'nonzeroExit', '20'],
        ['p95Desc', 'charlie-ci', 'p95Ms', '260'], ['p95Asc', 'bravo-ci', 'p95Ms', '0'],
      ]) {
        await sort.selectOption(order);
        const row = preview.first();
        const field = row.locator('[data-metric="' + key + '"]');
        await field.getByText(value, { exact: true }).waitFor();
        check(await row.getAttribute('data-device-id') === id && await field.innerText() === value, 'Wrong first device for ' + order);
      }
      await fits();
      await tab.locator('.dashboard-view-all').click();
      await search.waitFor();
      check(await rows.count() === 10 && await rows.first().getAttribute('data-device-id') === 'bravo-ci',
        'Full ranking lost the sort or page size');
      await next.click();
      await dialog.getByText('2 / 2').waitFor();
      check(await next.isDisabled() && await rows.count() === 3 &&
        await rows.last().locator('td[data-metric=p95Ms]').innerText() === '—', 'Incomplete last page or missing timing treated as zero');
      await search.fill('private-probe');
      await dialog.locator('[data-empty-kind=search]').getByRole('heading', {
        name: locale === 'en' ? 'No matching devices' : '没有匹配的设备', exact: true,
      }).waitFor();
      check(!await rows.count() && await focused(search), 'No-match search retained rows or moved focus');
      await privateSearch();
      await search.press('Escape');
      check(await search.inputValue() === '' && await focused(search) && await rows.count() === 10 &&
        !await dialog.locator('[data-empty-kind]').count(), 'Escape closed the dialog or failed to clear only the search');
      await search.fill('TeAm-WeSt');
      check(await rows.count() === 6 && (await rows.locator('.dashboard-ranked-device > span').allInnerTexts())
        .every(text => text === 'Orchard (team-west)'), 'Login search mixed accounts with the same display name');
      await privateSearch();
      await search.fill('CHIvE-19');
      check(await rows.count() === 1 && await rows.first().getAttribute('data-device-id') === 'archive-19' && !await next.count(),
        'Partial search missed a device outside the overview or retained redundant pagination');
      await search.fill('Orchard');
      await dialog.locator('select.dashboard-device-sort:visible').selectOption('callsAsc');
      await dialog.getByText('1 / 2').waitFor();
      await next.press('Enter');
      const choose = rows.first().locator('button.dashboard-device-select');
      await choose.waitFor();
      await readOwner(rows.first());
      check(await rows.first().getAttribute('data-device-id') === 'alpha-ci', 'Second page lost the selected sort');
      await fits();
      await privateSearch();
      const comparison = tab.url();
      if (width < 500) await choose.tap();
      else await choose.press('Enter');
      await total(30);
      await scope.getByText(/alpha-ci/).first().waitFor();
      await frames();
      check(await backToRank.isVisible() && await focused(scope), 'New statistics lost ranking origin or focus');
      const position = await scope.evaluate(el => {
        const viewport = el.closest('[data-page-scroll]').getBoundingClientRect();
        const legend = document.querySelector('.dashboard-legend').getBoundingClientRect();
        return { offset: el.getBoundingClientRect().top - viewport.top,
          visible: legend.top >= viewport.top && legend.bottom <= Math.min(innerHeight, viewport.bottom) };
      });
      if (width < 500) check(position.offset >= 0 && position.offset <= 8 && position.visible,
        'Selected device or outcomes out of view: ' + JSON.stringify(position));
      await scope.getByText(eastName).waitFor();
      check(!(await scope.innerText()).includes('usr_') && !await dialog.count(), 'Device or owner missing');
      check(await tab.locator('[data-fleet=all]').innerText() === '13', 'Device selection changed the current fleet');
      await tab.locator('.dashboard-legend [data-outcome=ok]').getByText('30%').waitFor();
      await tab.locator('.dashboard-reading').getByText(/30.*1/).waitFor();
      check(await tab.locator('.dashboard-jobs-table tr').filter({ has: drill }).locator('td').first().innerText() === '20',
        'Single-device job statuses used the wrong population');
      check((await groups.allInnerTexts()).join() === 'run_command,read_file', 'Unscoped tools');
      await byAuth.click();
      await groups.first().getByText('OAuth', { exact: true }).waitFor();
      check((await groups.allInnerTexts()).join() === 'OAuth,PAT' && await scope.isVisible() && !await byDevice.count(),
        'Authentication comparison widened the selected device scope');
      await byTool.click();
      await tab.locator('.dashboard-tool-actions select:visible').selectOption('p95Asc');
      await groups.first().getByText('read_file', { exact: true }).waitFor();
      await tab.locator('.dashboard-overall strong').getByText('73').waitFor();
      await tab.locator('.dashboard-history').getByRole('button', { name: label('调用数', 'Calls'), exact: true }).click();
      await tab.locator('.dashboard-bars [role=radio]').last().click();
      const column = await active.getAttribute('aria-label');
      const entry = tab.url();
      await fits();
      await drill.scrollIntoViewIfNeeded();
      await drill.focus();
      await frames();
      const top = await scroll();
      const before = audits.length;
      await drill.press('Enter');
      await tab.locator('.audit-jobs').getByText('run_command', { exact: true }).first().waitFor();
      const exact = { ...target, finishedFrom, finishedTo, mode: 'async', status: 'failed' };
      check(audits.length > before && audits.slice(before).every(p => Object.keys(exact).every(k => p[k] === exact[k]) && !p.includeHub),
        'Audit request widened the device, owner, generation or precise time interval');
      check(await tab.locator('.audit-jobs tbody tr.admin-call-row:visible').count() === 20,
        'Expected 20 device failures in the selected window');
      await privateSearch();
      const releaseDirectory = Promise.withResolvers();
      if (width < 500) await tab.route('**/api/admin/users', async route => {
        await releaseDirectory.promise;
        await mock(route);
      }, { times: 1 });
      if (width === 320 || width === 1440 && locale === 'zh-CN') await tab.goBack();
      else await button(label('返回 仪表盘', 'Back to Dashboard')).click();
      try {
        await drill.waitFor();
        await frames();
      } finally {
        releaseDirectory.resolve();
      }
      await scope.getByText(eastName).waitFor();
      await frames();
      check(tab.url() === entry && await focused(drill) && Math.abs(await scroll() - top) <= 3,
        'Audit return lost selected device, URL, reading position or focus');
      check(await active.getAttribute('aria-label') === column && await tab.locator('.dashboard-bars').getAttribute('data-metric') === 'calls'
        && await groups.first().innerText() === 'read_file', 'Audit return changed metric, interval or tool order');
      await backToRank.click();
      await search.waitFor();
      await frames();
      check(tab.url() === comparison && await search.inputValue() === 'Orchard' && await rows.count() === 3 &&
        await dialog.locator('select.dashboard-device-sort:visible').inputValue() === 'callsAsc' && await focused(choose),
        'Returning to the comparison lost search, page, ordering or focus');
      await privateSearch();
      if (width === 390 || width === 1440 && locale === 'en') await tab.goBack();
      else await tab.keyboard.press('Escape');
      await dialog.waitFor({ state: 'hidden' });
      await frames();
      const launcher = tab.locator('.dashboard-view-all');
      check(await sort.inputValue() === 'callsAsc' && await focused(launcher), 'Closing device details lost sort or entry focus');
      await launcher.press('Enter');
      await search.waitFor();
      check(await dialog.locator('select.dashboard-device-sort:visible').inputValue() === 'callsAsc' &&
        await search.inputValue() === '' && await rows.count() === 10, 'Reopening the list lost its ordering or restored a private search');
      await tab.goto(single.replace('24h', '7d'));
      await total(30);
      await viewRank.click();
      await preview.first().waitFor();
      await frames();
      check(await focused(byDevice) && queries.at(-1).window === '7d' && queries.at(-1).mode === 'async' &&
        !queries.at(-1).device && new URL(tab.url()).searchParams.get('rank') === 'devices',
        'Direct device link did not enter the corresponding ranking with a focused destination');
      reports.push({ width, locale, colorScheme, scroll: top, ...width < 500 && { deviceOffset: position.offset } });
      if (width !== 1440 || locale !== 'en') continue;

      // A manual read can fail while the ranking dialog is already open.
      const hold = Promise.withResolvers();
      await tab.route('**/api/admin/dashboard?*', async route => {
        await hold.promise;
        await route.fulfill({ status: 503, json: { code: 'dashboard_unavailable' } });
      }, { times: 1 });
      const refresh = tab.waitForRequest('**/api/admin/dashboard?*');
      try {
        await button('Refresh').click();
        await refresh;
        await tab.locator('.dashboard-view-all').click();
        await search.fill('private-probe');
        await dialog.locator('[data-empty-kind=search]').waitFor();
      } finally {
        hold.resolve();
      }
      const recover = dialog.getByRole('alert').getByRole('button', { name: 'Retry' });
      await recover.waitFor();
      check(!await dialog.locator('[data-empty-kind]').count() && !(await dialog.locator('#dashboard-device-title').innerText()).includes('0 /') &&
        await search.inputValue() === 'private-probe' &&
        (await dialog.getByRole('alert').innerText()).includes('Last successful sample'), 'Refresh error hid behind the dialog or lost search');
      await recover.click();
      await tab.locator('.page-heading button[aria-busy=false]').waitFor();
      await dialog.locator('[data-empty-kind=search]').waitFor();
      check(await search.inputValue() === 'private-probe' && !await dialog.getByRole('alert').count(), 'Recovery lost the original search');

      await tab.goto(dashboard + '?window=7d&mode=all&rank=devices&includeHub=true');
      await total(122);
      await preview.first().getByText('Orchard (team-west)').waitFor();
      await tab.locator('.dashboard-device-note').getByText(/Unattributed 3.*Hub 12/).waitFor();
      check(await preview.first().locator('[data-metric=calls]').innerText() === '41' && !await preview.locator('[data-metric=failedJobs]').count(),
        'Control-plane calls were attributed to a device or async-only statuses appeared in mixed mode');
      await byAuth.click();
      await groups.first().getByText('PAT', { exact: true }).waitFor();
      check(queries.at(-1).window === '7d' && queries.at(-1).includeHub === 'true' &&
        await tab.locator('.dashboard-tools-table tbody tr').first().locator('td').first().innerText() === '98',
        'Authentication comparison lost the 7-day window or Hub calls');
      await byDevice.click();
      await tab.locator('tr[data-device-id=alpha-ci] button.dashboard-device-select').click();
      await total(30);
      await backToRank.waitFor();
      const hub = tab.locator('.dashboard-filters input');
      check(await hub.isDisabled() && !await hub.isChecked() && await tab.locator('.dashboard-bars [role=radio]').count() === 7 &&
        queries.at(-1).window === '7d' && queries.at(-1).mode === 'all', 'Selected device widened or lost its 7-day scope');
      await tab.locator('.dashboard-exceptions button[aria-haspopup=dialog]').click();
      await tab.getByText(/Only async job statuses/).waitFor();
      check(!await tab.locator('.dashboard-categories a').count(), 'Offered an unscoped audit for this device');
      await tab.keyboard.press('Escape');
      const sync = /\/api\/admin\/dashboard\?.*mode=sync/;
      const held = Promise.withResolvers(), sent = Promise.withResolvers();
      await tab.route(sync, async route => {
        await held.promise;
        await mock(route);
        sent.resolve();
      }, { times: 1 });
      const pending = tab.waitForRequest(sync);
      try {
        await button('Sync').click();
        await pending;
        await tab.locator('.dashboard-overview[aria-busy=true]').waitFor();
        check(!await groups.count(), 'Showed another mode while waiting for device statistics');
        await button('Async').click();
        await drill.waitFor();
      } finally {
        held.resolve();
      }
      await sent.promise;
      await frames();
      check(await drill.isVisible() && await groups.first().innerText() === 'run_command',
        'Late sync response replaced newer async statistics');
      await tab.goBack();
      await preview.first().waitFor();
      check(await hub.isChecked() && await focused(tab.locator('tr[data-device-id=alpha-ci] button.dashboard-device-select')),
        'Lost the original comparison or Hub inclusion preference');
      await tab.locator('.dashboard-view-all').click();
      await search.fill('CHIvE-19');
      await rows.first().locator('button.dashboard-device-select').click();
      await total(0);
      await tab.locator('.dashboard-empty').getByRole('heading', { name: 'No executions in this selection', exact: true }).waitFor();
      await byAuth.click();
      await tab.locator('.dashboard-empty').getByRole('heading', { name: 'No executions in this selection', exact: true }).waitFor();
      check(!await tab.locator('.dashboard-legend dd span, .dashboard-empty a, .dashboard-drilldown, .dashboard-overall').count() &&
        !await groups.count(), 'No-sample device showed a rate, latency or unrelated record link');

      response = 'singleGroup';
      await tab.goto(overview);
      await total(30);
      for (const dimension of [byTool, byAuth, byDevice]) {
        await dimension.click();
        await dimension.and(tab.locator('[aria-pressed=true]')).waitFor();
        const order = tab.locator('.dashboard-tool-actions select:visible');
        check(!await tab.locator('.dashboard-overall').count(), 'Single group forced latency into the overview');
        await order.selectOption('p95Desc');
        await tab.locator('.dashboard-jobs-table tr').filter({ has: drill }).getByText('73', { exact: true }).waitFor();
        await tab.locator('.dashboard-tools-table:visible tbody, .dashboard-device-table:visible tbody')
          .getByText('73', { exact: true }).waitFor();
        await order.selectOption('callsDesc');
        await tab.locator('.dashboard-overall').waitFor({ state: 'detached' });
      }

      response = 'legacy';
      const guide = tab.locator('.dashboard-device-guide');
      await tab.goto(overview);
      await total(107);
      await byDevice.click();
      await guide.getByText(/does not report device statistics/).waitFor();
      check(!await tab.locator('.dashboard-device-table, [data-fleet]').count(), 'Legacy server exposed a partial fleet');
      await byAuth.click();
      await guide.getByText(/does not report calls by authentication method/).waitFor();
      check(!await groups.count(), 'Legacy server exposed tool metrics as authentication methods');
      const alert = tab.getByRole('alert');
      for (const scenario of ['legacy', 'unconfirmed', 'wrongOwner', 'wrongGeneration', 'wrongDevice',
        'missingRegistration', 'hubLeak', 'hubTool', 'noHistory', 'replaced']) {
        response = scenario;
        const start = queries.length;
        await tab.goto(single);
        await alert.filter({ hasText: scenario === 'replaced' ? /registered again/ : /did not confirm/ }).waitFor();
        check(queries.length === start + 1 && queries.at(-1).generation === target.generation &&
          !await tab.locator('.dashboard-total, .dashboard-tools-table, .dashboard-drilldown').count(),
          'Unconfirmed scope displayed results or silently fell back to the instance: ' + scenario);
      }
      response = 'ok';
      for (const status of [403, 404, 503]) {
        directoryStatus = status;
        const directory = tab.waitForResponse(r => new URL(r.url()).pathname === '/api/admin/users' && r.status() === status);
        await tab.goto(dashboard + '?window=7d&mode=all&rank=devices');
        await directory;
        await preview.first().getByText('Orchard (2)').waitFor();
        await preview.nth(2).getByText('Orchard (1)').waitFor();
        await frames();
        check(!/usr_|team-east|team-west/.test((await preview.allInnerTexts()).join()) &&
          !await preview.locator('[aria-label*="usr_"]').count(), 'An unavailable directory exposed a key or cached login');
        if (directoryStatus === 503) {
          await tab.locator('.dashboard-view-all').click();
          await search.fill('team-west');
          const retry = dialog.getByRole('button', { name: 'Retry' });
          await retry.waitFor();
          check(!await dialog.locator('[data-empty-kind]').count(), 'Unavailable directory falsely reported no matches');
          directoryStatus = 200;
          await retry.click();
          await rows.first().getByText('Orchard (team-west)').waitFor();
          check(await rows.count() === 6 && await search.inputValue() === 'team-west', 'Directory recovery changed the query');
        }
      }
      directoryStatus = 200;
      for (const broken of [single.replace('&generation=gen-a', ''), single + '&device=bravo-ci',
        single.replace('24h', 'startup'), single + '&includeHub=true']) {
        const start = queries.length;
        await tab.goto(broken);
        await alert.filter({ hasText: /missing or invalid/ }).waitFor();
        check(queries.length === start, 'An incomplete scope dispatched a dashboard query');
      }
      await tab.goto(single);
      await total(30);
      response = 'denied';
      await button('Refresh').click();
      await alert.getByRole('button', { name: 'Retry' }).waitFor();
      check(!(await tab.locator('main').innerText()).includes('Orchard') && !await drill.count(),
        'Permission denial retained device or job information');
      response = 'unavailable';
      const retry = tab.waitForResponse(r => new URL(r.url()).pathname === '/api/admin/dashboard' && r.status() === 503);
      await button('Retry').click();
      await retry;
      await viewRank.waitFor();
      check(!await tab.locator('.dashboard-device-scope, .dashboard-tools-table, .dashboard-total').count(),
        'A transient failure resurrected the revoked selection');
    } catch (error) {
      throw new Error([width, locale, colorScheme, tab.url(), ...errors, error.message].join(' '));
    } finally {
      await context.close();
    }
  }
  if (errors.length) throw new Error(errors.join('\n'));
  return reports;
}
