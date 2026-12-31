// Run with playwright-cli run-code --filename=tests/browser/admin/dashboard.browser.js against the local Console.
async page => {
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  const errors = [];
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  tab.on('pageerror', error => errors.push(error.message));
  const session = {
    authScope: 'a'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'admin',
    authMode: 'proxy_header', authMethod: 'proxy_header', pendingApprovalCount: 0, sudoUntil: null, devices: [{ id: 'pc', online: false }],
  };
  const sample = new Date(Date.now() - 120000).toISOString().replace(/\.\d+Z$/, '.123456789Z');
  const live = {
    sampledAt: sample, processStartedAt: new Date(Date.parse(sample) - 3 * 86400000).toISOString(), version: 'v1.0.0-rc25',
    paused: true, maxMemoryRatio: 0.88, onlineDevices: 3, pendingSync: 2, pendingAsync: 1, activeCalls: 1,
    activeJobs: 3, orphanedJobs: 1, pendingResults: 1,
  };
  const history = (range, totals) => {
    const size = range === '24h' ? 24 : 7;
    const step = range === '24h' ? 3600000 : 86400000;
    const stamp = i => new Date(Date.parse(live.sampledAt) - step * (size - i)).toISOString().replace('.123Z', '.123456789Z');
    const clean = totals.calls - totals.exceptionCalls;
    const buckets = Array.from({ length: size }, (_, i) => {
      const span = { from: stamp(i), to: stamp(i + 1) };
      if (i === 0 || totals.calls === 0) return { ...span, calls: null, exceptionCalls: null };
      const exceptionCalls = i === 4 ? totals.exceptionCalls : 0;
      const calls = Math.floor(clean / (size - 1)) + (i === 2 ? clean % (size - 1) : 0) + exceptionCalls;
      return { ...span, calls, exceptionCalls };
    });
    return { finishedFrom: stamp(0), finishedTo: stamp(size), buckets };
  };
  const tool = {
    name: 'run_command', hub: false, calls: 161, ok: 141, nonzeroExit: 14, truncated: 1,
    platformFailure: 4, executorTimeout: 2, executorCancelled: 0, unclassified: 0, other: 0,
  };
  const duration = (range, ms) => range === 'startup' ? { p95UpperMs: ms } : { p95Ms: ms };
  let pause;
  let status = 200;
  let legacy = false;
  const legacyRequests = [];
  const delayNext = () => {
    const gate = Promise.withResolvers();
    const started = Promise.withResolvers();
    const sent = Promise.withResolvers();
    pause = { gate, started, sent };
    return {
      started: started.promise,
      async release() { gate.resolve(); await sent.promise; },
    };
  };
  const audit = [];
  const owner = { ownerUserId: 'other', ownerDisplayName: 'Other account', deviceId: 'test-device', clientName: 'Sample', clientId: 'client' };
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'zh-CN');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget { close() {} };
      const observer = new MutationObserver(() => {
        const sample = document.querySelector('.dashboard-tools-table .dashboard-placeholder');
        if (!sample) return;
        observer.disconnect();
        const style = getComputedStyle(sample);
        window.dashboardLoading = { initial: style.opacity, delay: style.animationDelay, top: sample.getBoundingClientRect().top };
      });
      observer.observe(document, { childList: true, subtree: true });
    });
    await tab.route('**/api/**', async route => {
      const { pathname, searchParams } = new URL(route.request().url());
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/admin/maintenance') return route.fulfill({ json: {
        instanceHost: 'dashboard.example.test', paused: live.paused, debugAvailable: false, debugEnabled: false,
      } });
      if (pathname === '/api/admin/settings') return route.fulfill({ json: {
        allowSelfRegistration: false, selfRegistrationAvailable: false, agentReleaseUrl: '', agentReleaseConfigured: false,
        approvalDefaults: { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 900 }, approvalDefaultsRevision: 'a1',
        executionRetention: { retentionDays: 14, maxRetainedJobs: 500 }, executionRetentionRevision: 'r1',
        outputRedaction: { enabled: false, phones: false, publicIPs: false, privateIPs: false, exceptions: [], rules: [] },
        outputRedactionRevision: 'o1',
      } });
      if (pathname === '/api/admin/audit/devices') return route.fulfill({ json: { devices: [] } });
      if (pathname === '/api/admin/users') return route.fulfill({ json: { users: [] } });
      if (pathname === '/api/admin/audit/approvals') {
        const approvals = ['sync', 'sync', 'async'].map((mode, i) => ({
          ...owner, mode, id: 'request' + i, toolName: 'other_pending_' + i, onTimeout: 'deny',
          expiresAt: new Date(Date.now() + 100000).toISOString(),
        }));
        return route.fulfill({ json: { approvals } });
      }
      if (pathname === '/api/admin/audit/jobs') {
        audit.push(searchParams);
        const finishedTo = searchParams.get('finishedTo');
        const bounds = finishedTo ? { finishedFrom: searchParams.get('finishedFrom'), finishedTo } : {};
        const jobs = [{
          ...owner, mode: 'async', status: 'failed', id: 'job_older', toolName: 'older_than_24_hours',
          createdAt: live.processStartedAt, finishedAt: finishedTo || live.sampledAt, grantId: 'test', timeoutSeconds: 30,
        }];
        return route.fulfill({ json: { ...bounds, jobs, total: finishedTo ? 58 : 208, page: 1 } });
      }
      if (pathname !== '/api/admin/dashboard') return route.fulfill({ status: 404 });
      if (legacy) {
        legacyRequests.push(searchParams.toString());
        if (searchParams.has('devices')) return route.fulfill({ status: 400, json: { code: 'invalid_request' } });
      }
      const responseStatus = status;
      const held = pause;
      pause = undefined;
      if (held) {
        held.started.resolve();
        await held.gate.promise;
      }
      const mode = searchParams.get('mode');
      const range = searchParams.get('window');
      const hub = searchParams.get('includeHub') === 'true';
      if (mode === 'async' && hub) errors.push('Control plane requested for async jobs');
      const tools = [{ ...tool, name: mode === 'sync' ? 'read_file' : 'run_command', ...duration(range, mode === 'async' ? 5 : 500) }];
      if (range !== 'startup' && mode === 'all') tools.push({
        ...tool, name: 'search_files', calls: 3297, ok: 3059, nonzeroExit: 144, platformFailure: 63, executorTimeout: 31,
        truncated: 725, p95Ms: 120,
      });
      if (hub) tools.push({ ...tool, name: 'get_device_context', hub: true, ...duration(range, 60) });
      if (mode === 'async') {
        Object.assign(tools[0], { calls: 27, ok: 9, nonzeroExit: 18, platformFailure: 0, executorTimeout: 0 });
        for (const name of ['read_file', 'write_file', 'search_files', 'list_directory']) {
          const executorTimeout = name === 'read_file' ? 4 : 0;
          tools.push({ ...tool, name, calls: 20, ok: 9, nonzeroExit: 11 - executorTimeout,
            platformFailure: 0, executorTimeout, ...duration(range, 80) });
        }
      }
      const jobs = [
        { status: 'failed', completions: 58, ...duration(range, range === 'startup' ? 120000 : 5) },
        { status: 'succeeded', completions: 45, ...duration(range, 500) },
        { status: 'cancelled', completions: 4 },
      ];
      if (range === '7d' && mode === 'async') { tools.length = 0; jobs.length = 0; }
      const sum = key => tools.reduce((value, row) => value + row[key], 0);
      const exceptionCalls = sum('platformFailure') + sum('executorTimeout');
      const totals = { calls: sum('calls'), ok: sum('ok'), nonzeroExit: sum('nonzeroExit'), exceptionCalls,
        truncated: sum('truncated'), ...tools.length && duration(range, 390) };
      const json = { ...live, tools, jobs, exceptionCalls, platformFailureCalls: sum('platformFailure') };
      if (!legacy) {
        Object.assign(json, { totalDevices: 12, offlineDevices: 7, disabledDevices: 2, totals });
        if (range !== 'startup') json.history = history(range, totals);
      }
      await route.fulfill(responseStatus === 200 ? { json } : { status: responseStatus, json: { code: 'dashboard_unavailable' } });
      if (held) held.sent.resolve();
    });
    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.emulateMedia({ colorScheme: 'dark' });
    const cold = delayNext();
    await tab.goto(new URL(page.url()).origin + '/admin/dashboard');
    const table = tab.locator('.dashboard-tools-table');
    const drilldown = tab.locator('.dashboard-jobs-table .dashboard-drilldown[href*="status=failed"]');
    const metrics = tab.locator('.dashboard-outcomes');
    const bars = tab.locator('.dashboard-bars [role="radio"]');
    const scroll = () => tab.locator('main [data-page-scroll]').evaluate(node => node.scrollTop);
    const frames = () => tab.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await cold.started;
    await table.locator('tbody .dashboard-placeholder').first().waitFor();
    await tab.waitForFunction(() => getComputedStyle(document.querySelector('.dashboard-tools-table .dashboard-placeholder')).opacity === '1');
    const loading = await tab.evaluate(() => ({
      ...window.dashboardLoading, after: document.querySelector('.dashboard-tools-table .dashboard-placeholder').getBoundingClientRect().top,
    }));
    check(loading.initial === '0' && loading.delay === '0.15s' && Math.abs(loading.top - loading.after) <= 1,
      'The initial skeleton flashed or changed the table position: ' + JSON.stringify(loading));
    check(await tab.locator('.dashboard-current[aria-busy=true], .dashboard-overview[aria-busy=true]').count() === 2 &&
      !await tab.locator('.dashboard-empty, .dashboard-placeholder:not([aria-hidden=true])').count(), 'Pending dashboard claimed data');
    check(await metrics.locator('strong > .dashboard-placeholder').evaluateAll(nodes => nodes.length > 0 &&
      nodes.every(node => node.clientWidth > 0)), 'An outcome placeholder collapsed to zero width');
    check(await tab.locator('.dashboard-stat').count() === 4, 'Cold load collapsed the Hub status area');
    check(await table.getByRole('columnheader').count() === 6 && !await tab.locator('.dashboard-overall').count(),
      'Default overview should focus on outcomes');
    await cold.release();
    await table.getByText('run_command').waitFor();
    await metrics.locator('.dashboard-heading .help-icon-btn').first().click();
    await metrics.getByRole('tooltip').filter({ hasText: 'P95 上界（ms） · 390' }).waitFor();
    await tab.keyboard.press('Escape');
    await tab.locator('.dashboard-stat').first().getByText('12', { exact: true }).waitFor();
    check((await tab.locator('.dashboard-stat').first().innerText()).replace(/\s+/g, '') === '设备总数12在线3离线7禁用2',
      'Instance counts mixed private and Hub scopes');
    await tab.locator('.dashboard-current a[href="/devices?status=offline"]').getByText(/我的离线设备 1 台/).waitFor();
    await tab.locator('.dashboard-times').getByText(/数据已过期/).waitFor();
    check(!(await tab.locator('.dashboard-times').innerText()).includes('rc25'), 'Build metadata should be on demand');
    await tab.locator('.dashboard-hub').click();
    await tab.getByRole('dialog', { name: 'Hub' }).getByText('Hub v1.0.0-rc25').waitFor();
    await tab.keyboard.press('Escape');
    await tab.locator('.dashboard-exceptions .button').click();
    await tab.locator('#dashboard-categories').getByText('执行已取消').waitFor();
    await tab.locator('.dashboard-categories a[href="/admin/audit?kind=jobs&mode=all&status=failed"]').waitFor();
    await tab.keyboard.press('Escape');
    check(await table.getByRole('row').count() === 2, 'Control plane visible by default');
    const sort = tab.getByRole('combobox', { name: '工具排序' });
    await sort.selectOption('p95Desc');
    await table.locator('tbody tr td:last-child').getByText('500', { exact: true }).waitFor();
    await sort.selectOption('callsDesc');
    await metrics.locator('.dashboard-overall').waitFor({ state: 'detached' });
    await table.getByRole('button', { name: 'run_command · 故障与异常' }).click();
    await tab.getByRole('tooltip').getByText(/平台故障 4/).waitFor();
    await tab.keyboard.press('Escape');
    const select = name => tab.getByRole('button', { name, exact: true }).click();
    const toolbar = tab.locator('.dashboard-toolbar');
    const toolbarY = (await toolbar.boundingBox()).y;
    const tableY = (await table.boundingBox()).y;
    const slow = delayNext();
    await select('近 24 小时');
    await slow.started;
    await table.locator('tbody .dashboard-placeholder').first().waitFor();
    check(await table.getByRole('rowheader').count() === 0, 'Old values appeared under a different time window');
    const stable = await tab.evaluate(async ([expectedY, expectedTableY]) => {
      const start = performance.now();
      while (performance.now() - start < 500) {
        await new Promise(resolve => requestAnimationFrame(resolve));
        if (document.querySelectorAll('.dashboard-stat').length !== 4 ||
            Math.abs(document.querySelector('.dashboard-toolbar').getBoundingClientRect().y - expectedY) > 1 ||
            Math.abs(document.querySelector('.dashboard-tools-table').getBoundingClientRect().y - expectedTableY) > 1) return false;
      }
      return true;
    }, [toolbarY, tableY]);
    check(stable, 'Dashboard structure moved while the new time window was loading');
    await slow.release();
    await table.getByText('run_command').waitFor();
    check((await toolbar.boundingBox()).y === toolbarY, 'Time window changed toolbar position');
    check(Math.abs((await table.boundingBox()).y - tableY) <= 1, 'Time window changed table position');
    await metrics.getByText('3,458', { exact: true }).waitFor();
    for (const value of ['3,200', '92.54%', '158', '4.57%', '100', '2.89%', '726']) {
      await metrics.getByText(value, { exact: true }).waitFor();
    }
    check(await bars.count() === 24, 'Expected 24 hourly intervals');
    const selected = tab.locator('.dashboard-bars [aria-checked="true"]');
    check((await selected.getAttribute('aria-label')).includes('异常 100'), 'Expected peak issue interval');
    await selected.press('Home');
    check((await selected.getAttribute('aria-label')).includes('无样本'), 'Missing hour was treated as zero');
    check(await selected.getAttribute('data-empty') === 'true', 'Missing interval is visually indistinguishable');
    await selected.press('ArrowRight');
    check((await selected.getAttribute('aria-label')).includes('异常 0'), 'Missing observed zero');
    check(!await selected.locator('span').count() && !await selected.getAttribute('data-empty'), 'Zero drew an issue bar');
    await select('调用数');
    await bars.nth(1).click();
    await tab.locator('.dashboard-reading strong').getByText(/调用数 146 · 异常 0/).waitFor();
    check(await bars.nth(1).locator('span').isVisible(), 'Switching to calls failed to draw the sample');
    const sourceUrl = tab.url();
    const maintenanceLink = tab.locator('main a[href="/admin/maintenance"]');
    await maintenanceLink.click();
    await tab.getByRole('tab', { name: '运行维护', selected: true }).waitFor();
    await tab.getByRole('button', { name: '恢复工具执行' }).waitFor();
    await tab.getByRole('tab', { name: '常规设置' }).click();
    await tab.locator('.admin-settings').waitFor();
    await select('返回 仪表盘');
    await tab.waitForURL(sourceUrl);
    await maintenanceLink.and(tab.locator(':focus')).waitFor();
    await tab.locator('.dashboard-reading strong').getByText(/调用数 146 · 异常 0/).waitFor();
    await tab.goForward();
    await tab.getByRole('tab', { name: '常规设置', selected: true }).waitFor();
    await tab.getByRole('tab', { name: '运行维护' }).click();
    await tab.locator('.maintenance-panel').waitFor();
    await tab.goBack();
    await tab.waitForURL(sourceUrl);
    await maintenanceLink.and(tab.locator(':focus')).waitFor();
    await tab.locator('.dashboard-reading strong').getByText(/调用数 146 · 异常 0/).waitFor();
    await select('近 7 天');
    await tab.locator('.dashboard-history').getByText('每 24 小时', { exact: true }).waitFor();
    check(await bars.count() === 7, 'Expected seven daily intervals');
    await select('近 24 小时');
    await tab.locator('.dashboard-history').getByText('每小时', { exact: true }).waitFor();

    const early = delayNext();
    await select('同步');
    await early.started;
    await select('异步');
    await table.getByText('run_command').waitFor();
    await early.release();
    await drilldown.waitFor();
    await metrics.getByText('107', { exact: true }).waitFor();
    for (const value of ['45', '42.06%', '58', '54.21%', '4', '3.74%']) {
      await metrics.getByText(value, { exact: true }).waitFor();
    }
    check(await tab.locator('.dashboard-jobs-table tbody tr').count() === 3, 'Job statuses mixed into call totals');
    await sort.selectOption('exceptionsDesc');
    await table.locator('tbody tr code').first().filter({ hasText: 'read_file' }).waitFor();
    await sort.selectOption('exceptionsAsc');
    await table.locator('tbody tr code').last().filter({ hasText: 'read_file' }).waitFor();
    check(await table.getByText('read_file').isVisible() &&
      await table.getByText('run_command').isVisible(), 'Slow sync response replaced the newer async view');
    await select('全部');
    const includeHub = tab.getByRole('checkbox', { name: '显示 Hub 控制面工具' });
    await tab.locator('.dashboard-filters input:enabled').waitFor();
    await includeHub.focus();
    await tab.keyboard.press('Space');
    await table.getByText('控制面', { exact: true }).waitFor();
    check(await includeHub.isChecked(), 'Hub filter lost its selected state');
    const hubLabel = tab.locator('.dashboard-filters label span:visible');
    await hubLabel.click();
    await tab.locator('.dashboard-filters input:not(:checked)').waitFor();
    await hubLabel.click();
    await table.getByText('控制面', { exact: true }).waitFor();
    await sort.selectOption('p95Asc');
    await table.locator('.dashboard-th-help').filter({ hasText: 'P95（ms）' }).waitFor();
    await metrics.locator('.dashboard-overall').getByText('390', { exact: true }).waitFor();
    await table.locator('tbody tr code').first().filter({ hasText: 'get_device_context' }).waitFor();
    const stale = delayNext();
    status = 503;
    await tab.locator('.page-heading').getByRole('button', { name: '刷新' }).click();
    await stale.started;
    status = 200;
    check(await table.getByText('run_command').isVisible() && !await tab.locator('.dashboard-placeholder').count() &&
      await sort.inputValue() === 'p95Asc', 'Same-scope refresh replaced results or reset the sorting');
    await select('异步');
    await drilldown.waitFor();
    await tab.locator('.page-heading button[aria-busy="false"]').waitFor();
    await stale.release();
    check(await includeHub.isDisabled() && !await includeHub.isChecked(), 'Control plane was active for async jobs');
    check(!await tab.getByRole('alert').count(), 'A manual refresh error leaked to another mode');
    await select('全部');
    await table.getByText('控制面', { exact: true }).waitFor();
    check(await includeHub.isChecked(), 'Control plane preference lost after switching back');

    status = 503;
    await tab.locator('.page-heading').getByRole('button', { name: '刷新' }).click();
    await tab.getByRole('alert').filter({ hasText: '上次成功采样' }).waitFor();
    check(await table.getByText('run_command').isVisible(), 'Refresh failure discarded the last success');
    status = 200;
    await tab.locator('.page-heading').getByRole('button', { name: '重试' }).click();
    await tab.getByRole('alert').waitFor({ state: 'hidden' });
    await tab.locator('.dashboard-stat a[href="/admin/audit?kind=approvals"]').click();
    await tab.getByText('other_pending_0', { exact: true }).first().waitFor();
    const checking = delayNext();
    await select('返回 仪表盘');
    await checking.started;
    await frames();
    check(!await table.locator('tbody code').count() && !await tab.locator('.dashboard-stat a, .dashboard-drilldown').count(),
      'Cross-route return exposed cached data before permission recheck');
    await checking.release();
    await table.getByText('控制面', { exact: true }).waitFor();
    check(await sort.inputValue() === 'p95Asc' && await includeHub.isChecked(), 'Audit return lost dashboard filters');
    for (const [width, height] of [[1366, 768], [390, 844]]) {
      await tab.setViewportSize({ width, height });
      const top = await tab.locator('.page-heading').evaluate(node => node.clientHeight);
      const toolbarHeight = await toolbar.evaluate(node => node.clientHeight);
      check(top <= (width > 1000 ? 40 : 80), 'Page heading exceeds its row budget at ' + width);
      check(toolbarHeight <= (width > 1000 ? 40 : 90), 'Filters exceed their row budget at ' + width);
    }
    await tab.locator('.dashboard-hub').click();
    await tab.getByRole('dialog', { name: 'Hub' }).getByText(/Hub 启动于/).waitFor();
    await tab.keyboard.press('Escape');
    await tab.getByRole('combobox', { name: '执行模式' }).selectOption('async');
    await drilldown.waitFor();
    check(await includeHub.isDisabled(), 'Control plane selector allowed async changes');
    check(!await table.getByText('控制面', { exact: true }).count(), 'Control plane row survived a mode change');
    const visible = await metrics.evaluate(node => node.getBoundingClientRect().bottom <=
      document.querySelector('[data-page-scroll]').getBoundingClientRect().bottom);
    check(visible, 'Call totals, outcomes or top issue missing from the first phone viewport');
    for (const locale of ['en', 'zh-CN']) {
      await select(locale === 'en' ? '切换界面语言' : 'Switch language');
      await select(locale === 'en' ? 'English' : '简体中文');
      await tab.locator('html[lang="' + locale + '"]').waitFor();
      for (const [width, height] of [[1864, 1033], [1366, 768], [320, 640], [390, 844]]) {
        await tab.setViewportSize({ width, height });
        for (const colorScheme of ['light', 'dark']) {
          await tab.emulateMedia({ colorScheme });
          await tab.locator('html[data-theme="' + colorScheme + '"]').waitFor();
          const overflow = await tab.locator('main, [data-page-scroll], .dashboard-stats, .dashboard-stat, .dashboard-section, .dashboard-filters, .dashboard-table-scroll, .dashboard-tools-compact, .dashboard-exceptions, .dashboard-outcomes, .dashboard-history, .dashboard-row')
            .evaluateAll(nodes => nodes.filter(node => node.scrollWidth > node.clientWidth + 1).map(node => node.className));
          check(!overflow.length, 'Dashboard overflow at ' + width + ' in ' + colorScheme + ' ' + locale + ' ' + overflow.join(', '));
        }
      }
    }
    await tab.locator('.dashboard-exceptions .button').click();
    await tab.locator('#dashboard-categories').getByText('执行超时').waitFor();
    await tab.keyboard.press('Escape');
    await tab.locator('.dashboard-tools-compact summary').first().click();
    await tab.locator('.dashboard-tools-compact details[open]').getByText('执行超时').waitFor();
    await tab.locator('.dashboard-tools-compact summary').first().click();
    check((await drilldown.innerText()).includes('同一时段'), 'Missing exact audit link');
    await drilldown.scrollIntoViewIfNeeded();
    await frames();
    const before = await scroll();
    check(before > 0, 'Expected scroll for audit return');
    await drilldown.click();
    await tab.getByText('older_than_24_hours', { exact: true }).first().waitFor();
    check(audit.at(-1).get('mode') === 'async' && audit.at(-1).get('status') === 'failed', 'Wrong audit mode or status');
    const from = new Date(Date.parse(sample) - 86400000).toISOString().replace('.123Z', '.123456789Z');
    check(audit.at(-1).get('finishedFrom') === from &&
      audit.at(-1).get('finishedTo') === live.sampledAt, 'Lost exact completion interval');
    await select('返回 仪表盘');
    await drilldown.waitFor();
    await frames();
    check(Math.abs(await scroll() - before) < 3, 'Audit return lost reading position');
    check(await tab.getByRole('combobox', { name: '统计时间范围' }).inputValue() === '24h', 'Return lost time window');
    check(await sort.inputValue() === 'p95Asc' && new URL(tab.url()).searchParams.get('includeHub') === 'true',
      'Exact audit return lost sort or Hub preference');
    await tab.getByRole('combobox', { name: '统计时间范围' }).selectOption('7d');
    await tab.locator('.dashboard-empty a[href="/jobs?mode=async"]').waitFor();
    check(await tab.locator('[data-empty-kind=tools]').getByRole('heading', {
      name: '当前范围内暂无执行记录', exact: true,
    }).count() === 1, 'An empty result should use one tool-state message');
    check(!(await metrics.innerText()).includes('%') && await bars.count() === 7, 'Empty selection invented percentages');
    check(await tab.locator('.dashboard-bars [data-empty]').count() === 7, 'Missing week appeared as known zero');
    check(await sort.isVisible() && await sort.isDisabled(), 'Sort missing for empty results');
    check(!await tab.locator('main table tbody tr').count(), 'Empty window retained stale stats');
    status = 503;
    await tab.locator('.page-heading').getByRole('button', { name: '刷新' }).click();
    await tab.getByRole('alert').filter({ hasText: '上次成功采样' }).waitFor();
    check(!await tab.locator('[data-empty-kind], .dashboard-placeholder').count() && await bars.count() === 7 &&
      await tab.getByRole('combobox', { name: '统计时间范围' }).inputValue() === '7d', 'A failed refresh also claimed an empty window');
    status = 200;
    const retryingEmpty = delayNext();
    await tab.locator('.page-heading').getByRole('button', { name: '重试' }).click();
    await retryingEmpty.started;
    await frames();
    check(!await tab.locator('[data-empty-kind]').count(), 'An unverified retry claimed an empty result');
    await retryingEmpty.release();
    await tab.locator('[data-empty-kind=tools]').waitFor();
    await tab.getByRole('alert').waitFor({ state: 'hidden' });
    await tab.getByRole('combobox', { name: '统计时间范围' }).selectOption('24h');
    await drilldown.waitFor();
    legacy = true;
    await tab.locator('.page-heading').getByRole('button', { name: '刷新' }).click();
    await tab.getByText('当前 Hub 未提供分时数据').waitFor();
    await tab.locator('.dashboard-stat').getByText('在线设备', { exact: true }).waitFor();
    await tab.locator('.page-heading .help-icon-btn').click();
    await tab.locator('.page-heading [role=tooltip]').filter({ hasText: '当前 Hub 仅提供在线数' }).waitFor();
    await tab.keyboard.press('Escape');
    check(await bars.count() === 0 && (await drilldown.innerText()).includes('保留期') &&
      !(await drilldown.getAttribute('href')).includes('finishedFrom'), 'Legacy Hub claimed a precise audit');
    legacy = false;
    status = 403;
    await tab.locator('.page-heading').getByRole('button', { name: '刷新' }).click();
    const retry = tab.getByRole('alert').getByRole('button', { name: '重试' });
    await retry.waitFor();
    check(!await tab.locator('.dashboard-stat, .dashboard-drilldown').count() &&
      new URL(tab.url()).pathname === '/admin/dashboard', 'Forbidden dashboard leaked data or ended the session');
    status = 200;
    const resumed = delayNext();
    await retry.click();
    await resumed.started;
    await tab.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    check(!await tab.locator('.dashboard-drilldown').count(), 'Retry exposed data before access was restored');
    await resumed.release();
    await drilldown.waitFor();
    legacyRequests.length = 0;
    const address = new URL(page.url()).origin + '/admin/dashboard?window=24h&mode=async';
    status = 503;
    await tab.goto(address);
    await tab.getByRole('alert').waitFor();
    check(!await tab.locator('.dashboard-placeholder, .dashboard-empty, .dashboard-stat, .dashboard-total, .dashboard-drilldown').count() &&
      await tab.locator('.dashboard-toolbar').isVisible(), 'First-read failure displayed a sample, a loader or an empty state');
    status = 200;
    const recovering = delayNext();
    await tab.locator('.page-heading').getByRole('button', { name: '重试' }).click();
    await recovering.started;
    const sampling = tab.locator('.dashboard-times');
    const chart = tab.locator('.dashboard-history');
    await chart.locator('.dashboard-placeholder').first().waitFor();
    const sampleHeight = (await sampling.boundingBox()).height;
    const chartHeight = (await chart.boundingBox()).height;
    check(!await bars.count() && !await tab.locator('.dashboard-issues').count(), 'Loading a historical window showed results');
    await recovering.release();
    await drilldown.waitFor();
    check(Math.abs((await sampling.boundingBox()).height - sampleHeight) <= 1 && Math.abs((await chart.boundingBox()).height - chartHeight) <= 1,
      'The phone header or chart resized after the sample arrived');
    legacy = true;
    await tab.goto(address + '&rank=devices');
    const guide = tab.locator('.dashboard-device-guide');
    await guide.getByText(/当前 Hub 未提供设备统计/).waitFor();
    await metrics.getByText('107', { exact: true }).waitFor();
    check(!await tab.getByRole('alert').count() && await guide.locator('a[href="/admin/audit?kind=devices"]').isVisible(),
      'A legacy Hub rejected the ranking and hid supported data or device audit');
    await tab.getByRole('combobox', { name: '统计时间范围' }).selectOption('7d');
    await metrics.getByText('0', { exact: true }).first().waitFor();
    check(legacyRequests.join('|') === 'window=24h&mode=async&devices=true|window=24h&mode=async|window=7d&mode=async',
      'Legacy device projection retried or widened filters: ' + legacyRequests.join('|'));
    legacyRequests.length = 0;
    await tab.goto(address + '&fleet=offline');
    await metrics.getByText('107', { exact: true }).waitFor();
    await tab.getByText(/当前 Hub 未提供设备统计/).waitFor();
    check(legacyRequests.length === 2 && !await tab.getByRole('alert').count(), 'Legacy fleet lost the instance snapshot');
    legacyRequests.length = 0;
    await tab.goto(address + '&device=pc&userId=owner&generation=old');
    await tab.getByRole('alert').getByText(/Hub 未确认/).waitFor();
    check(legacyRequests.length === 1 && legacyRequests[0].includes('generation=old') &&
      !await tab.locator('.dashboard-total, .dashboard-drilldown, .dashboard-history').count(),
      'Legacy Hub widened an explicit device query');
    check(errors.length === 0, errors.join('\n'));
    return { loading, toolbarY, tableY, before, passed: 'Dashboard totals, intervals, sort, audit, fallback, permissions, 16 locale/theme/size combinations' };
  } finally {
    await tab.close();
  }
}
