// Serve web/ with Vite and use playwright-cli run-code --filename=tests/browser/admin/admin-audit.browser.js.
async page => {
  const tab = await page.context().newPage();
  const origin = new URL(page.url()).origin;
  const assert = (ok, message) => { if (!ok) throw new Error(message); };
  const failures = [];
  tab.setDefaultTimeout(6000);
  tab.on('pageerror', error => failures.push(error.message));
  const owner = { ownerUserId: 'owner', ownerDisplayName: 'Alice' };
  const createdAt = '2026-12-20T10:00:00Z';
  const device = { ...owner, id: 'pc', enabled: true, online: true, offlineSince: null, platform: 'linux', createdAt };
  let devices = [device];
  let role = 'admin';
  let denyDevices = false;
  let delayReturn;
  const login = 'alice-' + 'a'.repeat(54);
  const users = [
    { userId: 'owner', displayName: 'Alice', proxyUsername: login, username: 'alice' },
    { userId: 'other', displayName: 'Bob', proxyUsername: 'bob', username: 'bob' },
  ];
  const jobs = Array.from({ length: 104 }, (_, i) => ({
    ...owner, mode: 'async', id: 'job_' + (i + 1), status: 'succeeded', deviceId: device.id,
    toolName: 'tool_' + (i + 1), grantId: 'grant_' + (i + 1), clientId: 'pat:token_' + (i + 1),
    clientName: 'CLI ' + (i + 1), createdAt, timeoutSeconds: 30, execMs: 10 + i,
  }));
  jobs[0].clientName = 'Integration-' + 'x'.repeat(95);
  const call = {
    ...owner, mode: 'sync', id: 'call_' + 'b'.repeat(90), requestId: 'request_sync', status: 'failed',
    deviceId: device.id, toolName: 'read_file', clientId: 'client', clientName: 'Client', grantId: 'grant',
    durationMs: 2100, createdAt, authType: 'oauth', outcomeSource: 'executor', outcomeReason: 'tool_error',
    isError: true, truncated: true, redacted: true,
  };
  const tokens = Array.from({ length: 17 }, (_, i) => ({
    ...owner, id: 'token_' + (i + 1), name: 'PAT ' + (i + 1), grantId: 'grant_' + (i + 1), createdAt,
  }));
  const grants = [{
    ...owner, id: 'grant_2', clientName: 'Client', clientId: 'client', issuedAt: createdAt,
    lastUsedAt: '2026-12-23T01:02:03Z', expiresAt: '2030-12-30T12:34:56Z', refreshable: false,
  }];
  let approvals = ['allow', 'deny', ''].map((onTimeout, index) => ({
    ...owner, mode: 'async', id: jobs[index].id, deviceId: device.id, toolName: jobs[index].toolName,
    clientId: jobs[index].clientId, clientName: jobs[index].clientName, onTimeout,
    expiresAt: new Date(Date.now() + (index === 2 ? -1 : 1) * 30_000).toISOString(),
  }));
  approvals.push({ ...approvals[1], id: jobs[16].id, toolName: jobs[16].toolName, clientId: jobs[16].clientId });
  let jobError;
  let latest;
  const delayed = Promise.withResolvers();
  const table = tab.locator('#admin-audit-panel table');
  const summary = tab.locator('.audit-summary');
  const drawer = tab.getByRole('dialog', { name: 'Execution details' });
  const search = tab.getByRole('searchbox', { name: 'Search execution metadata' });
  const selectTab = async label => {
    await tab.getByRole('tab', { name: label }).click();
    await tab.getByRole('tab', { name: label, selected: true }).waitFor();
  };
  const refresh = tab.getByRole('button', { name: 'Refresh', exact: true });
  const row = text => table.locator('tbody tr').filter({ has: tab.getByText(text, { exact: true }) });
  const details = table.locator('.admin-audit-extra');
  const openIdentifiers = async (container, value) => {
    const disclosure = container.locator('.audit-identifiers');
    await disclosure.waitFor();
    assert(!await disclosure.evaluate(el => el.open) && !(await container.innerText()).includes(value),
      'An internal ID was visible before expanding Technical identifiers: ' + value);
    await disclosure.locator('summary').click();
    await disclosure.getByText(value, { exact: true }).waitFor();
  };
  const scrollTop = () => tab.locator('.audit-frame [data-page-scroll]').evaluate(el => el.scrollTop);
  const checkReturn = async (kind, back) => {
    delayReturn = { kind, gate: Promise.withResolvers() };
    try {
      const read = tab.waitForRequest(request => new URL(request.url()).pathname === '/api/admin/audit/' + kind);
      await back();
      await read;
      await tab.locator('#admin-audit-tab-' + kind + '[aria-selected="true"]').waitFor();
      await tab.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      assert(!await table.locator('tbody tr:not(.audit-loading)').count() && !await drawer.count(),
        'History restored ' + kind + ' before a fresh authorization and identity check');
    } finally {
      delayReturn.gate.resolve();
      delayReturn = undefined;
    }
  };
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget { close() {} };
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: async text => { window.copied = text; } } });
    });
    await tab.route('**/api/**', async route => {
      const request = route.request();
      const { pathname, searchParams } = new URL(request.url());
      if (request.method() !== 'GET') failures.push(request.method() + ' ' + pathname);
      if (pathname === '/api/session') return route.fulfill({ json: {
        userId: 'admin', role, authMode: 'proxy_header', authMethod: 'proxy_header',
        authScope: 'a'.repeat(43), devices: [], pendingApprovalCount: 0,
      } });
      if (role !== 'admin') failures.push('Non-admin requested ' + pathname);
      if (pathname === '/api/admin/dashboard') return route.fulfill({ json: {
        sampledAt: new Date().toISOString(), processStartedAt: createdAt, version: 'v1.0.0', paused: false,
        maxMemoryRatio: 0.2, onlineDevices: devices.length, pendingSync: 0, pendingAsync: approvals.length,
        activeCalls: 0, activeJobs: 0, orphanedJobs: 0, exceptionCalls: 0, pendingResults: 0, tools: [], jobs: [],
      } });
      if (pathname === '/api/admin/users') return route.fulfill({ json: { users } });
      if (delayReturn && pathname === '/api/admin/audit/' + delayReturn.kind) await delayReturn.gate.promise;
      if (pathname === '/api/admin/audit/devices') return route.fulfill(denyDevices
        ? { status: 403, json: { code: 'forbidden' } } : { json: { devices } });
      if (pathname === '/api/admin/audit/tokens') return route.fulfill({ json: { tokens } });
      if (pathname === '/api/admin/audit/grants') return route.fulfill({ json: { grants } });
      if (pathname === '/api/admin/audit/approvals') return route.fulfill({ json: { approvals } });
      if (pathname !== '/api/admin/audit/jobs') {
        failures.push('Not a metadata route: ' + pathname);
        return route.fulfill({ status: 404 });
      }
      if (jobError) return route.fulfill({ status: jobError, json: { code: jobError === 403 ? 'forbidden' : 'jobs_unavailable' } });
      const params = Object.fromEntries(searchParams);
      latest = params;
      if (params.q === 'slow') {
        await delayed.promise;
        return route.fulfill({ json: { jobs: [jobs[0]], page: 1, total: 1 } });
      }
      if (params.mode === 'async' && params.includeHub) failures.push('Hub tools mixed into async scope');
      const limit = Number(params.limit);
      const source = params.mode === 'all' ? [...jobs, call] : params.mode === 'sync' ? [call] : jobs;
      const result = source.filter(item => (!params.q || item.toolName === params.q)
        && (!params.userId || item.ownerUserId === params.userId)
        && (!params.status || item.status === params.status)
        && (!params.device || item.deviceId === params.device));
      if (params.sort === 'duration_desc') result.reverse();
      const anchor = result.findIndex(item => item.id === params.anchor);
      const current = anchor >= 0 ? Math.floor(anchor / limit) + 1 : Number(params.page);
      return route.fulfill({ json: {
        jobs: result.slice((current - 1) * limit, current * limit), page: current, total: result.length,
      } });
    });
    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'light' });
    await tab.goto(origin + '/admin/audit');
    const keyword = tab.getByRole('searchbox', { name: 'Search audit records' });
    await keyword.fill('nothing-here');
    await tab.getByRole('heading', { name: 'No matching audit records' }).waitFor();
    const grantTab = tab.getByRole('tab', { name: 'OAuth grants' });
    const before = (await grantTab.boundingBox()).x;
    await selectTab('Executions');
    await row('tool_1').waitFor();
    await selectTab('Access tokens');
    await row('PAT 1').waitFor();
    assert(Math.abs((await grantTab.boundingBox()).x - before) < 1, 'Loading counts shifted tabs');
    assert(await keyword.inputValue() === '', 'Device search leaked into tokens');
    await summary.getByText(/Unexpired PATs .*Snapshot 17 .*Showing 15/).waitFor();
    await row('PAT 1').getByText('Never used').waitFor();
    await row('PAT 1').getByText('Never', { exact: true }).waitFor();
    await tab.getByRole('button', { name: 'Show more' }).click();
    await row('PAT 17').getByRole('button').click();
    await details.getByText('Matching async jobs · 1').waitFor();
    assert(!await details.getByRole('button', { name: /Matching async jobs/ }).count(), 'Match count was a broader link');
    const savedScroll = await scrollTop();
    await details.getByRole('button', { name: 'View all async jobs for this user' }).click();
    await row('tool_1').waitFor();
    await tab.getByRole('button', { name: 'Back to Cross-user audit · Access tokens' }).waitFor();
    assert(latest.userId === 'owner' && latest.mode === 'async' && !latest.q, 'Incorrect user scope');
    await row('tool_2').waitFor();
    await checkReturn('tokens', () => tab.goBack());
    await details.getByRole('button', { name: 'View all async jobs for this user' }).waitFor();
    assert(await details.getByRole('button', { name: 'View all async jobs for this user' }).evaluate(el => el === document.activeElement),
      'Returning did not focus the original token action');
    assert(await scrollTop() >= savedScroll - 2, 'Returning lost the token list position');
    await openIdentifiers(details, 'token_17');
    await selectTab('Devices');
    assert(await keyword.inputValue() === 'nothing-here', 'Device keyword lost');
    await selectTab('OAuth grants');
    await table.getByText('Last issued/refreshed').waitFor();
    await summary.getByText(/Active OAuth grants/).waitFor();
    await row('Client').getByRole('button').click();
    await details.getByText('Matching async jobs · 1').waitFor();
    await details.getByRole('button', { name: 'View all async jobs for this user' }).click();
    await row('tool_1').waitFor();
    await checkReturn('grants', () => tab.goBack());
    await openIdentifiers(details, 'grant_2');
    await selectTab('Approvals');
    for (const [tool, label] of [['tool_1', 'Allow on expiry'], ['tool_2', 'Deny on expiry'], ['tool_3', 'Expires without execution'], ['tool_3', 'Expired']]) {
      await row(tool).getByText(label, { exact: true }).waitFor();
    }
    await selectTab('Access tokens');
    await row('PAT 1').getByRole('button').click();
    await details.getByRole('button', { name: 'Approvals (1)' }).click();
    await row('tool_1').waitFor();
    assert(!await row('tool_17').count(), 'PAT 1 also opened the approvals for PAT 17');
    await summary.getByText(/Snapshot 4 .*Matched 1/).waitFor();
    await tab.goBack();
    await openIdentifiers(details, 'token_1');
    await selectTab('Approvals');
    assert(!await keyword.inputValue(), 'A related approval placed an internal token ID in the search field');
    await tab.getByRole('button', { name: 'Clear related record filter' }).click();
    await row('tool_17').waitFor();
    await row('tool_1').getByRole('button').click();
    await details.getByText('Allow on expiry').waitFor();
    await details.getByRole('button', { name: 'View async jobs for this user and device' }).click();
    await tab.getByRole('tab', { name: 'Executions', selected: true }).waitFor();
    await tab.getByRole('button', { name: 'Back to Cross-user audit · Approvals' }).waitFor();
    await row('tool_2').waitFor();
    assert(latest.userId === 'owner' && latest.device === 'pc', 'Approval jump widened owner/device scope');
    await checkReturn('approvals', () => tab.goBack());
    await details.getByText('Allow on expiry').waitFor();
    approvals = approvals.slice(1);
    await refresh.click();
    await row('tool_1').waitFor({ state: 'detached' });

    await selectTab('Executions');
    await tab.locator('.audit-options-toggle').click();
    await tab.getByRole('button', { name: 'All modes', exact: true }).click();
    await summary.getByText(/Matched 105/).waitFor();
    const status = tab.getByRole('combobox', { name: 'Filter by execution status' });
    await status.selectOption('queued');
    await tab.getByRole('heading', { name: 'No matching audit records' }).waitFor();
    await selectTab('Devices');
    await selectTab('Executions');
    assert(await status.inputValue() === 'queued', 'Changing tabs discarded the execution status');
    await tab.getByRole('button', { name: 'Sync calls', exact: true }).click();
    await row('read_file').waitFor();
    await summary.getByText(/Async-only statuses paused/).waitFor();
    assert(!latest.status, 'Sync mode sent an async-only condition');
    await tab.getByRole('button', { name: 'All modes', exact: true }).click();
    await tab.getByRole('heading', { name: 'No matching audit records' }).waitFor();
    assert(await status.inputValue() === 'queued', 'Returning to mixed mode did not restore status');
    await status.selectOption('');
    await summary.getByText(/Matched 105/).waitFor();
    const pending = tab.waitForRequest(req => new URL(req.url()).searchParams.get('q') === 'slow');
    await search.fill('slow');
    await pending;
    await search.fill('tool_101');
    await row('tool_101').waitFor();
    delayed.resolve();
    await summary.getByText('Matched 1 · Showing 1').waitFor();
    await row('tool_101').getByRole('button').press('Enter');
    await openIdentifiers(drawer, 'job_101');
    await drawer.getByRole('button', { name: 'Copy job ID' }).click();
    assert(await tab.evaluate(() => window.copied) === 'job_101', 'Wrong job ID');
    await tab.keyboard.press('Escape');
    await drawer.waitFor({ state: 'hidden' });
    assert(await row('tool_101').getByRole('button').evaluate(el => el === document.activeElement), 'Drawer did not restore focus');
    await search.clear();
    await row('tool_101').waitFor();
    for (const [size, number] of [[20, 6], [50, 3], [100, 2]]) {
      if (size !== 20) await tab.getByRole('combobox', { name: 'Page size' }).selectOption(String(size));
      await tab.locator('.execution-page-numbers [aria-current="page"]').getByText(String(number), { exact: true }).waitFor();
      assert(latest.anchor === 'job_101' && !latest.q, 'Clearing the keyword lost the selected ID');
      await table.locator('tr[data-current]').getByText('tool_101', { exact: true }).waitFor();
    }
    await selectTab('Access tokens');
    await row('PAT 17').waitFor();
    await selectTab('Executions');
    await row('tool_101').waitFor();
    assert(await tab.getByRole('button', { name: 'All modes', exact: true }).getAttribute('aria-pressed') === 'true', 'Mode lost on tab change');
    assert(await tab.getByRole('combobox', { name: 'Page size' }).inputValue() === '100', 'Page size lost');
    await tab.getByRole('combobox', { name: 'Page size' }).selectOption('20');
    await row('read_file').waitFor();
    await row('read_file').getByRole('button').press('Space');
    await openIdentifiers(drawer, call.id);
    for (const [name, value] of [['Copy call ID', call.id], ['Copy request ID', call.requestId]]) {
      await drawer.getByRole('button', { name }).click();
      assert(await tab.evaluate(() => window.copied) === value, name);
    }
    await tab.keyboard.press('Escape');
    await drawer.waitFor({ state: 'hidden' });
    await tab.getByRole('combobox', { name: 'Page number', exact: true }).selectOption('1');
    await row('tool_1').waitFor();
    await tab.locator('.audit-options-toggle').click();
    const heights = [];
    for (const theme of ['light', 'dark']) {
      await tab.emulateMedia({ colorScheme: theme });
      await tab.locator('html[data-theme="' + theme + '"]').waitFor();
      for (const width of [1366, 1200, 390]) {
        await tab.setViewportSize({ width, height: width === 390 ? 844 : 768 });
        await tab.locator('.sidebar .nav-more').waitFor({ state: width === 390 ? 'visible' : 'detached' });
        const geometry = await table.evaluate(el => {
          const scroll = el.closest('[data-page-scroll]').getBoundingClientRect();
          const rows = [...el.querySelectorAll('tbody tr')].map(row => row.getBoundingClientRect());
          const targets = [...document.querySelectorAll('main, .audit-controls, [data-page-scroll], .execution-pagination')];
          return {
            count: rows.length, scroll, first: rows[0], last: rows.at(-1),
            visible: rows.filter(r => r.top >= scroll.top && r.bottom <= scroll.bottom).length,
            height: rows[0].height, overflow: targets.filter(t => t.scrollWidth > t.clientWidth + 1).map(t => t.className),
          };
        });
        assert(!geometry.overflow.length, 'Horizontal overflow: ' + geometry.overflow.join(', '));
        assert(geometry.visible >= (width === 1366 ? 8 : 4), 'Too few complete rows: ' + JSON.stringify(geometry));
        heights.push([theme, width, geometry.visible, geometry.height]);
        await row('tool_1').getByText('tool_1', { exact: true }).click();
        await openIdentifiers(drawer, 'job_1');
        await drawer.getByText(jobs[0].clientName, { exact: true }).waitFor();
        await drawer.locator('.admin-audit-heading').getByText('Alice', { exact: true }).waitFor();
        assert(await drawer.evaluate(el => [el, el.querySelector('.side-drawer-body')].every(node => node.scrollWidth <= node.clientWidth + 1)), 'Long audit names overflowed');
        await drawer.getByRole('button', { name: 'Dismiss' }).click();
        await drawer.waitFor({ state: 'hidden' });
        assert(await row('tool_1').getByRole('button').evaluate(el => el === document.activeElement), 'Row click did not restore focus');
      }
    }
    await tab.setViewportSize({ width: 1200, height: 768 });
    await tab.locator('.sidebar .nav-more').waitFor({ state: 'detached' });
    const lastAction = row('tool_20').getByRole('button');
    await lastAction.scrollIntoViewIfNeeded();
    await tab.getByRole('button', { name: 'Back to top', exact: true }).waitFor();
    await lastAction.click();
    await openIdentifiers(drawer, 'job_20');
    await tab.keyboard.press('Escape');
    await drawer.waitFor({ state: 'hidden' });
    jobs.unshift({ ...jobs[0], id: 'job_new', toolName: 'new_tool' });
    await refresh.click();
    const selected = table.locator('tr[data-current]');
    const currentPage = tab.locator('.execution-page-numbers [aria-current="page"]');
    await currentPage.getByText('2', { exact: true }).waitFor();
    await selected.getByText('tool_20', { exact: true }).waitFor();
    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.getByRole('combobox', { name: 'Page number', exact: true }).selectOption('1');
    await row('new_tool').waitFor();
    assert(!await row('tool_20').count(), 'Page one used a stale pre-insertion snapshot');
    await tab.getByRole('combobox', { name: 'Page number', exact: true }).selectOption('2');
    await row('tool_20').getByRole('button').click();
    await openIdentifiers(drawer, 'job_20');
    await tab.keyboard.press('Escape');
    await drawer.waitFor({ state: 'hidden' });
    await tab.locator('.audit-options-toggle').click();
    await tab.getByRole('combobox', { name: 'Sort executions' }).selectOption('duration_desc');
    await currentPage.getByText('5', { exact: true }).waitFor();
    await selected.getByText('tool_20', { exact: true }).waitFor();
    assert(latest.sort === 'duration_desc' && latest.anchor === 'job_20', 'Sort dropped the anchor');
    jobError = 403;
    await refresh.click();
    const retry = tab.getByRole('button', { name: 'Retry' });
    await retry.waitFor();
    assert(new URL(tab.url()).pathname === '/admin/audit', 'A denied resource ended the console session');
    await table.waitFor({ state: 'detached' });
    assert(!await tab.locator('.execution-pagination, .admin-audit-extra').count(), 'Revoked audit results retained prior metadata');
    jobError = 503;
    await retry.click();
    await tab.getByRole('tab', { name: 'Executions', selected: true }).waitFor();
    await retry.waitFor();
    assert(!await table.count(), 'Retry failure revived revoked audit data');
    jobError = undefined;
    await retry.click();
    await selected.getByText('tool_20', { exact: true }).waitFor();

    await row('tool_17').getByRole('button').click();
    await drawer.getByRole('button', { name: 'Locate token PAT 17' }).click();
    await row('PAT 17').waitFor();
    jobError = 503;
    await checkReturn('jobs', () => tab.goBack());
    await retry.waitFor();
    assert(!await table.count() && !await drawer.count(), 'Failed verification rendered cached execution metadata');
    jobError = undefined;
    await retry.click();
    await selected.getByText('tool_17', { exact: true }).waitFor();

    // Each related-resource jump has its own parent, even after a tab replaces its URL.
    const dashboard = origin + '/admin/dashboard?window=24h&mode=async&sort=p95Asc';
    const pendingAudit = tab.locator('.dashboard-stat a[href="/admin/audit?kind=approvals"]');
    const crumb = tab.locator('header .crumb-return');
    const headerButton = name => tab.locator('header').getByRole('button', { name, exact: true });
    devices = [...Array.from({ length: 16 }, (_, i) => ({ ...device, id: 'pc-' + i })), device];
    for (const [width, chinese] of [[1366, false], [390, true], [320, true], [320, false]]) {
      await tab.setViewportSize({ width, height: width < 980 ? 844 : 768 });
      await tab.goto(dashboard);
      if (chinese) {
        await headerButton('Switch language').click();
        await tab.getByRole('button', { name: '简体中文' }).click();
      }
      const deviceTab = chinese ? '设备' : 'Devices';
      const backToDevice = headerButton(chinese ? '返回 跨用户审计 · 设备' : 'Back to Cross-user audit · Devices');
      const backToDashboard = headerButton(chinese ? '返回 仪表盘' : 'Back to Dashboard');
      const query = tab.getByRole('searchbox', { name: chinese ? '搜索审计记录' : 'Search audit records' });
      const jump = details.getByRole('button', { name: chinese ? '查看该用户在此设备上的异步作业' : 'View async jobs for this user and device' });
      for (const method of ['header', 'switched', 'browser']) {
        await pendingAudit.click();
        await tab.getByRole('tab', { name: chinese ? '待审批' : 'Approvals', selected: true }).waitFor();
        await selectTab(deviceTab);
        await backToDashboard.waitFor();
        await query.fill('Alice');
        await tab.getByRole('button', { name: chinese ? '显示更多' : 'Show more' }).click();
        await row('pc').getByRole('button').click();
        await jump.focus();
        const parent = tab.url();
        const top = await scrollTop();
        assert(top > 0 && !parent.includes('Alice'), 'Device history lost its position or exposed its search');
        if (width === 320 && method === 'header') {
          const font = await tab.addStyleTag({ content: 'html { font-size: 20px !important; }' });
          await tab.locator('.header-back-to-top').waitFor();
          const fits = await backToDashboard.locator('span:visible').evaluate(el => {
            const box = el.getBoundingClientRect();
            return el.clientWidth >= el.scrollWidth - 1 && el.clientHeight >= el.scrollHeight - 1 &&
              box.top >= 0 && box.bottom <= el.closest('header').getBoundingClientRect().bottom;
          });
          assert(fits, 'Dashboard return label clipped beside back-to-top at 125% text size');
          await font.evaluate(el => el.remove());
        }
        await jump.press('Enter');
        await row('tool_1').waitFor();
        const target = new URL(tab.url());
        assert(target.searchParams.get('kind') === 'jobs' && target.searchParams.get('device') === 'pc'
          && target.searchParams.get('userId') === 'owner' && target.searchParams.get('mode') === 'async', 'Incorrect audit child URL');
        await backToDevice.waitFor();
        const visibleTarget = await backToDevice.locator('span:visible').evaluate((node, label) => {
          const text = node.innerText;
          const range = document.createRange();
          const end = node.lastChild;
          if (!end.textContent.endsWith(label)) return false;
          range.setStart(end, end.length - label.length);
          range.setEnd(end, end.length);
          const target = range.getBoundingClientRect();
          const bounds = node.getBoundingClientRect();
          return text.endsWith(label) && node.scrollWidth <= node.clientWidth + 1 && target.width > 0
            && target.left >= bounds.left - 1 && target.right <= bounds.right + 1
            && target.right <= innerWidth && target.bottom <= node.closest('header').getBoundingClientRect().bottom;
        }, deviceTab);
        assert(visibleTarget, 'Return target truncated at ' + width + ' for ' + deviceTab);
        assert(!await backToDashboard.count(), 'Nested audit jump still advertised a dashboard return');
        if (method === 'switched') {
          await selectTab(deviceTab);
          await query.fill('pc-1');
          await selectTab(chinese ? '访问令牌' : 'Access tokens');
        }
        if (method === 'browser') await tab.goBack();
        else await backToDevice.click();
        await tab.getByRole('tab', { name: deviceTab, selected: true }).waitFor();
        await row('pc').locator('[aria-expanded="true"]').waitFor();
        await jump.waitFor();
        await backToDashboard.waitFor();
        assert(tab.url() === parent && await query.inputValue() === 'Alice', 'Return changed the source device list');
        assert(await jump.evaluate(el => document.activeElement === el), 'Audit return did not focus the originating action');
        assert(Math.abs(await scrollTop() - top) < 3, 'Audit return did not restore the device list position');
        if (method === 'browser') await tab.goBack();
        else await backToDashboard.click();
        await pendingAudit.waitFor();
        assert(tab.url() === dashboard && !await crumb.count(), 'Second return missed the original dashboard');
        assert(await tab.locator('.dashboard-filters select').first().inputValue() === '24h', 'Dashboard window changed on return');
      }
    }
    await tab.goto(origin + '/admin/audit?userId=owner');
    await tab.getByRole('button', { name: 'Show more' }).click();
    await row('pc').getByRole('button').click();
    assert(!await crumb.count(), 'Direct audit URL invented a parent');
    await details.getByRole('button', { name: 'View async jobs for this user and device' }).click();
    await row('tool_1').waitFor();
    devices = [{ ...device, createdAt: '2026-12-23T01:02:03Z' }];
    await checkReturn('devices', () => tab.goBack());
    await row('pc').waitFor();
    assert(!await details.count() && !await table.locator('button:focus').count(), 'History focused a re-created device');
    await row('pc').getByRole('button').click();
    await details.getByRole('button', { name: 'View async jobs for this user and device' }).click();
    await row('tool_1').waitFor();
    denyDevices = true;
    await checkReturn('devices', () => headerButton('Back to Cross-user audit · Devices').click());
    await retry.waitFor();
    assert(!await crumb.count() && !await table.count(), 'Returning without SSE or a manual refresh exposed revoked devices');
    denyDevices = false;
    await retry.click();
    await row('pc').waitFor();
    await openIdentifiers(details, 'owner');
    await details.getByRole('button', { name: 'View async jobs for this user and device' }).click();
    await row('tool_1').waitFor();
    denyDevices = true;
    await refresh.click();
    await retry.waitFor();
    await headerButton('Back to Cross-user audit · Devices').click();
    await tab.waitForURL(origin + '/admin/audit?userId=owner');
    await retry.waitFor();
    assert(!await crumb.count() && !await table.count(), 'Back resurrected unauthorized device data');
    denyDevices = false;
    devices = [{ ...device, createdAt: '2026-12-24T01:02:03Z' }];
    await retry.click();
    await row('pc').waitFor();
    assert(!await details.count(), 'A replacement device inherited an old expansion');
    await row('pc').getByRole('button').click();
    await details.getByRole('button', { name: 'View async jobs for this user and device' }).click();
    await row('tool_1').waitFor();
    role = 'user';
    await tab.reload();
    await tab.getByText('You do not have access to this page.').waitFor();
    assert(!await crumb.count() && !await table.count(), 'Role change retained an admin return route');
    await tab.goBack();
    await tab.waitForURL(origin + '/admin/audit?userId=owner');
    await tab.getByText('You do not have access to this page.').waitFor();
    assert(!await table.count(), 'Browser history exposed a revoked audit list');
    assert(!failures.length, failures.join(', '));
    return heights;
  } finally {
    delayed.resolve();
    await tab.close();
  }
}
