// Serve the Console locally, then run with playwright-cli run-code --filename=tests/browser/admin/admin-audit-window.browser.js.
async page => {
  const tab = await page.context().newPage();
  const origin = new URL(page.url()).origin;
  const assert = (ok, message) => { if (!ok) throw new Error(message); };
  const failures = [];
  tab.setDefaultTimeout(6000);
  tab.on('pageerror', error => failures.push(error.message));
  const finishedFrom = '2026-12-20T08:00:00.123456781Z';
  const finishedTo = '2026-12-21T08:00:00.123456781Z';
  const exact = { finishedFrom, finishedTo };
  const bounds = new URLSearchParams(exact).toString();
  const audit = origin + '/admin/audit?kind=jobs&mode=async&status=failed&' + bounds;
  const dashboard = origin + '/admin/dashboard?window=24h&mode=async&sort=exceptionsDesc';
  const createdAt = '2026-12-19T10:00:00Z';
  const device = { id: 'pc', ownerUserId: 'owner', ownerDisplayName: 'Alice', enabled: true, online: true, offlineSince: null, createdAt };
  const jobs = Array.from({ length: 58 }, (_, i) => ({
    ownerUserId: 'owner', ownerDisplayName: 'Alice', mode: 'async', status: 'failed',
    deviceId: 'pc', id: 'job_' + (i + 1), toolName: 'window_job_' + (i + 1),
    clientName: 'CLI', clientId: 'c', grantId: 'grant', timeoutSeconds: 30, createdAt,
    finishedAt: i === 0 ? finishedTo : finishedFrom, execMs: 100 + i,
  }));
  const tools = Array.from({ length: 20 }, (_, i) => ({
    name: 'tool_' + i, hub: false, calls: i ? 5 : 12, ok: i ? 2 : 7,
    nonzeroExit: i ? 3 : 1, executorTimeout: 0, executorCancelled: 0, platformFailure: i ? 0 : 4,
    unclassified: 0, other: 0, truncated: 0, p95Ms: 500,
  }));
  const stamp = i => new Date(Date.parse(finishedFrom) + i * 3600000).toISOString().replace('.123Z', '.123456781Z');
  const buckets = Array.from({ length: 24 }, (_, i) => ({
    from: stamp(i), to: stamp(i + 1), calls: i ? 4 : 15, exceptionCalls: i ? 0 : 4,
  }));
  const requests = [];
  let response = 'exact';
  const accessCheck = Promise.withResolvers();
  const range = tab.locator('.audit-finished-window');
  const table = tab.locator('.audit-jobs');
  const summary = tab.locator('.audit-summary');
  const row = name => table.getByText(name, { exact: true });
  const button = name => tab.getByRole('button', { name, exact: true });
  const drill = tab.locator('.dashboard-jobs-table .dashboard-drilldown[href*="status=failed"]');
  const dashboardScroll = () => tab.locator('main [data-page-scroll]').evaluate(el => el.scrollTop);
  const frames = () => tab.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget { close() {} };
    });
    await tab.route('**/api/**', async route => {
      const { pathname, searchParams } = new URL(route.request().url());
      const json = value => route.fulfill({ json: value });
      if (route.request().method() !== 'GET') failures.push('Unexpected write: ' + pathname);
      if (pathname === '/api/session') return json({
        userId: 'admin', role: 'admin', authMode: 'proxy_header', authMethod: 'proxy_header',
        authScope: 'a'.repeat(43), devices: [], pendingApprovalCount: 0,
      });
      if (response === 'denied' && pathname !== '/api/admin/dashboard') {
        await accessCheck.promise;
        return route.fulfill({ status: 403, json: { code: 'forbidden' } });
      }
      if (pathname === '/api/admin/users') return json({ users: [
        { userId: 'owner', displayName: 'Alice', username: 'alice', proxyUsername: 'alice' },
      ] });
      if (pathname === '/api/admin/audit/devices') return json({ devices: [device] });
      if (pathname === '/api/admin/dashboard') return json({
        sampledAt: finishedTo, processStartedAt: createdAt, version: 'v1.0.0', paused: false,
        totalDevices: 1, onlineDevices: 1, offlineDevices: 0, disabledDevices: 0, maxMemoryRatio: 0.4,
        pendingAsync: 0, pendingSync: 0, activeCalls: 0, activeJobs: 0, orphanedJobs: 0, pendingResults: 0,
        exceptionCalls: 4, totals: { calls: 107, ok: 45, nonzeroExit: 58, exceptionCalls: 4, truncated: 0, p95Ms: 500 },
        history: { ...exact, buckets }, tools, jobs: [
          { status: 'succeeded', completions: 45, p95Ms: 500 },
          { status: 'failed', completions: 58, p95Ms: 500 },
          { status: 'cancelled', completions: 4, p95Ms: 500 },
        ],
      });
      if (pathname !== '/api/admin/audit/jobs') {
        failures.push('Unexpected route: ' + pathname);
        return route.fulfill({ status: 404 });
      }
      const p = Object.fromEntries(searchParams);
      requests.push(p);
      if (!p.finishedFrom) return json({ jobs: [{ ...jobs[0], toolName: 'retained_job', finishedAt: createdAt }], page: 1, total: 208 });
      if (p.finishedFrom !== finishedFrom || p.finishedTo !== finishedTo || p.mode !== 'async' || !p.page || p.includeHub) {
        failures.push('Wrong window: ' + JSON.stringify(p));
      }
      if (response === 'rejected') return route.fulfill({ status: 400, json: { code: 'invalid_request' } });
      if (response === 'legacy') return json({ jobs, total: 208, page: 1 });
      if (response === 'mismatch') return json({ ...exact, finishedTo: finishedFrom, jobs, total: 58, page: 1 });
      if (response === 'outside') return json({ ...exact, jobs: [{ ...jobs[0], finishedAt: finishedTo.replace('781Z', '782Z') }], total: 1, page: 1 });
      if (response === 'wrongMode') return json({ ...exact, jobs: [{ ...jobs[0], mode: 'sync' }], total: 1, page: 1 });
      if (response === 'wrongStatus') return json({ ...exact, jobs: [{ ...jobs[0], status: 'cancelled' }], total: 1, page: 1 });
      if (response === 'wrongOwner') return json({ ...exact, jobs: [{ ...jobs[0], ownerUserId: 'other' }], total: 1, page: 1 });
      if (response === 'wrongDevice') return json({ ...exact, jobs: [{ ...jobs[0], deviceId: 'other' }], total: 1, page: 1 });
      const items = jobs.filter(item => (!p.q || item.toolName === p.q) && (!p.status || p.status === item.status));
      if (p.sort === 'duration_desc') items.reverse();
      const anchor = items.findIndex(job => job.id === p.anchor);
      const current = anchor >= 0 ? Math.floor(anchor / Number(p.limit)) + 1 : Number(p.page);
      return json({ ...exact, total: items.length, page: current, jobs: items.slice((current - 1) * p.limit, current * p.limit) });
    });

    for (const [width, chinese, colorScheme] of [[1864, false, 'light'], [1366, true, 'dark'], [390, true, 'light'], [320, false, 'dark']]) {
      await tab.setViewportSize({ width, height: width < 980 ? 844 : width > 1400 ? 1033 : 768 });
      await tab.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      await tab.goto(dashboard);
      if (chinese) {
        await button('Switch language').click();
        await button('简体中文').click();
        await tab.locator('html[lang="zh-CN"]').waitFor();
      }
      await drill.scrollIntoViewIfNeeded();
      await drill.focus();
      await frames();
      const top = await dashboardScroll();
      assert(top > 0, 'Dashboard fixture did not scroll at ' + width);
      await drill.press('Enter');
      await row('window_job_1').waitFor();
      assert(tab.url() === audit && requests.at(-1).status === 'failed', 'Drilldown lost its precise interval or status');
      await summary.getByText(chinese ? '匹配 58 · 本页 20' : 'Matched 58 · Showing 20').waitFor();
      const times = await range.locator('time').evaluateAll(nodes => nodes.map(node => node.dateTime));
      assert(times[0] === finishedFrom && times[1] === finishedTo, 'Visible interval lost nanoseconds');
      assert(await table.locator('td[data-field="finishedAt"] time').first().getAttribute('datetime') === finishedTo, 'Row showed submission time');
      const overflow = await tab.locator('main, .audit-controls, .audit-finished-window, .audit-finished-times, [data-page-scroll], .execution-pagination')
        .evaluateAll(nodes => nodes.filter(node => node.scrollWidth > node.clientWidth + 1).map(node => node.className));
      assert(!overflow.length, 'Horizontal overflow at ' + width + ': ' + overflow.join(','));
      await button(chinese ? '查看精确完成时段' : 'Exact completion interval').click();
      const tip = tab.getByRole('tooltip');
      await tip.filter({ hasText: finishedFrom }).waitFor();
      assert((await tip.innerText()).includes(finishedTo), 'Incomplete UTC endpoints');
      await tab.keyboard.press('Escape');
      await tab.locator('.audit-options-toggle').click();
      if (width < 980) {
        await tab.locator('.execution-filter-button').click();
        const modal = tab.getByRole('dialog');
        await modal.getByRole('combobox').selectOption('cancelled');
        await tab.keyboard.press('Escape');
        await modal.waitFor({ state: 'hidden' });
        assert(requests.at(-1).status === 'failed', 'Discarded status reached the audit service');
        await tab.locator('.execution-mode-select').selectOption('sync');
      } else {
        await button(chinese ? '全部模式' : 'All modes').click();
      }
      const confirm = tab.getByRole('alertdialog');
      await confirm.waitFor();
      await tab.keyboard.press('Escape');
      await confirm.waitFor({ state: 'hidden' });
      assert(tab.url() === audit && await row('window_job_1').isVisible(), 'Cancel widened the interval');
      if (width === 390) await tab.goBack();
      else await button(chinese ? '返回 仪表盘' : 'Back to Dashboard').click();
      await drill.waitFor();
      await frames();
      assert(tab.url() === dashboard, 'Wrong dashboard return address');
      assert(await tab.locator('.dashboard-filters select').first().inputValue() === '24h' &&
        await tab.locator('.dashboard-filters select').nth(1).inputValue() === 'async' &&
        await tab.locator('.dashboard-sort-full').inputValue() === 'exceptionsDesc', 'Dashboard controls changed');
      assert(Math.abs(await dashboardScroll() - top) <= 3, 'Lost dashboard scroll position at ' + width);
      if (width === 1864) {
        response = 'denied';
        try {
          const reads = ['/api/admin/users', '/api/admin/audit/devices', '/api/admin/audit/jobs'].map(path =>
            tab.waitForRequest(request => new URL(request.url()).pathname === path));
          await tab.locator('.dashboard-jobs-table a[href*="status=cancelled"]').click();
          await Promise.all(reads);
          await tab.locator('.audit-loading').waitFor();
          await frames();
          assert(!await tab.locator('.audit-scope option[value="owner"], .audit-jobs tbody tr:not(.audit-loading)').count(),
            'A new window revealed cached owners or rows before access was checked');
        } finally {
          accessCheck.resolve();
        }
        await button('Retry').waitFor();
        assert(!await tab.locator('.audit-controls, .audit-jobs').count(), 'Denied audit retained old metadata');
        response = 'exact';
      }
    }

    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.goto(audit);
    await row('window_job_1').waitFor();
    const start = requests.length;
    await button('Next page').click();
    await row('window_job_21').waitFor();
    await tab.locator('.audit-options-toggle').click();
    await tab.getByRole('combobox', { name: 'Sort executions' }).selectOption('duration_desc');
    await row('window_job_58').waitFor();
    await tab.getByRole('combobox', { name: 'Filter by user' }).selectOption('owner');
    await tab.getByRole('searchbox', { name: 'Filter by device ID' }).fill('pc');
    await tab.waitForURL(url => url.searchParams.get('device') === 'pc');
    const keyword = tab.getByRole('searchbox', { name: 'Search execution metadata' });
    await keyword.fill('window_job_57');
    await summary.getByText('Matched 1 · Showing 1').waitFor();
    await row('window_job_57').click();
    await tab.getByRole('dialog').locator('.audit-identifiers > summary').click();
    await tab.getByRole('dialog').getByText('job_57', { exact: true }).waitFor();
    await tab.keyboard.press('Escape');
    await tab.getByRole('dialog').waitFor({ state: 'hidden' });
    await button('Clear search').click();
    await summary.getByText('Matched 58 · Showing 20').waitFor();
    await tab.getByRole('tab', { name: 'Devices' }).click();
    await tab.getByRole('tab', { name: 'Executions' }).click();
    await row('window_job_57').waitFor();
    assert(requests.slice(start).every(p => p.finishedFrom === finishedFrom && p.finishedTo === finishedTo),
      'A filter, sort or page change silently dropped the completion interval');
    await button('Remove interval').click();
    await row('retained_job').waitFor();
    const retained = requests.at(-1);
    assert(!retained.finishedFrom && !retained.finishedTo && retained.status === 'failed' && retained.userId === 'owner' &&
      retained.device === 'pc' && retained.sort === 'duration_desc', 'Removing the interval changed independent conditions');

    await tab.goto(audit);
    await row('window_job_1').waitFor();
    await tab.locator('.audit-options-toggle').click();
    await button('All modes').click();
    await button('Remove interval and switch').click();
    await row('retained_job').waitFor();
    assert(requests.at(-1).mode === 'all' && !new URL(tab.url()).searchParams.has('finishedTo'), 'Confirmed mode change retained its interval');

    for (const error of ['legacy', 'mismatch', 'outside', 'wrongMode', 'wrongStatus', 'wrongOwner', 'wrongDevice', 'rejected']) {
      response = error;
      const before = requests.length;
      await tab.goto(audit + '&userId=owner&device=pc');
      await tab.getByRole('alert').filter({ hasText: 'Hub did not confirm' }).waitFor();
      assert(requests.length === before + 1 && !await table.count() && !await tab.locator('.execution-pagination').count(),
        'Unverified results or wider automatic retry: ' + error);
    }
    response = 'exact';
    const before = requests.length;
    for (const broken of [audit.replace('async', 'sync'), audit.replace('failed', 'queued'), audit.replace('&finishedTo=', '&wrong=')]) {
      await tab.goto(broken);
      await tab.getByRole('alert').filter({ hasText: 'Invalid completion interval' }).waitFor();
      assert(!await table.count() && requests.length === before, 'Invalid window dispatched a wider request');
    }
    await button('Reset filters and view retained jobs').click();
    await row('retained_job').waitFor();
    assert(!failures.length, failures.join(', '));
    return 'Dashboard completion windows, return context, filters, mode confirmation and unsupported Hubs passed';
  } finally {
    await tab.close();
  }
}
