// Run against local Vite with playwright-cli run-code --filename=tests/browser/workflows/execution-pagination.browser.js.
async page => {
  const tab = await page.context().newPage();
  const origin = new URL(page.url()).origin;
  const check = (ok, reason) => { if (!ok) throw new Error(reason); };
  const errors = [];
  tab.setDefaultTimeout(5000);
  tab.on('pageerror', error => errors.push(error.message));
  const rows = tab.locator('.jobs-results:not([inert]) .job-list-item');
  const current = tab.locator('.job-list-item[aria-current]');
  const detail = tab.locator('.jobs-detail');
  const pager = tab.locator('.execution-pagination');
  const range = tab.locator('.jobs-results:not([inert]) .execution-range');
  const search = tab.getByRole('searchbox', { name: '搜索全部匹配范围内的执行记录' });
  const button = name => tab.getByRole('button', { name, exact: true });
  const checkbox = tab.getByRole('checkbox', { name: '显示 Hub 控制面工具' });
  const status = tab.locator('.execution-toolbar select').last();
  const paths = '/workspace/engineering/projects/console/src/components/shared/modules/long-common-directory/';
  function record(n) {
    const sync = n > 200 || n % 2 === 0;
    const name = 'module-' + String(n).padStart(3, '0');
    return {
      id: (sync ? 'call_' : 'job_') + n, ownerUserId: 'example', ownerDisplayName: '示例用户',
      deviceId: n > 200 ? '' : n % 3 ? 'workstation' : 'linux-dev', toolName: sync ? 'read_file' : 'run_command',
      targetSummary: sync ? paths + name + '/index.ts' : 'go test ' + paths + name + ' -count=1',
      createdAt: new Date(Date.UTC(2026, 11, 25, 10, 10, 0) - n * 1000).toISOString(),
      grantId: 'grant_a', clientId: 'app', clientName: 'Desktop',
      status: n % 5 ? 'succeeded' : 'failed', exitCode: n % 5 ? 0 : 2,
      ...sync ? { mode: 'sync', durationMs: n, requestId: 'req_' + n, authType: 'oauth', isError: n % 5 === 0,
        outcomeSource: 'executor', outcomeReason: n % 5 ? 'ok' : 'nonzero_exit', redacted: false, truncated: false }
        : { mode: 'async', execMs: n, timeoutSeconds: 30 },
    };
  }
  const records = Array.from({ length: 208 }, (_, index) => record(index + 1));
  let hold, denied, failure = 0, role = 'admin';
  const requests = [];
  const waitForCount = count => range.filter({ hasText: '共 ' + count + ' 条' }).waitFor({ state: 'attached' });
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'zh-CN');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget { close() {} };
    });
    await tab.route('**/api/**', async route => {
      const { pathname, searchParams: args } = new URL(route.request().url());
      check(route.request().method() === 'GET', 'Unexpected mutation');
      if (pathname === '/api/session') return route.fulfill({ json: {
        authScope: 'c'.repeat(43), userId: 'example', displayName: '示例用户', authMode: 'proxy_header',
        role, authMethod: 'proxy_header', pendingApprovalCount: 0,
        devices: ['workstation', 'linux-dev'].map(id => ({ id, online: true })),
      } });
      if (pathname === '/api/admin/dashboard') return route.fulfill({ json: {
        sampledAt: new Date().toISOString(), processStartedAt: '2026-12-19T00:00:00Z', version: 'v1.0.0',
        paused: false, maxMemoryRatio: 0.5, onlineDevices: 2, pendingSync: 0, pendingAsync: 0, activeCalls: 0,
        activeJobs: 0, orphanedJobs: 0, pendingResults: 0, tools: [], jobs: [], exceptionCalls: 0, platformFailureCalls: 0,
      } });
      if (pathname === '/api/devices') return route.fulfill({ json: { devices: [], updatesConfigured: false } });
      if (pathname === denied?.path) {
        await denied.wait;
        return route.fulfill({ status: 403, json: { code: 'request_failed' } });
      }
      if (pathname === '/api/jobs') {
        requests.push(args);
        if (hold) {
          const block = hold;
          hold = null;
          await block;
        }
        if (failure) return route.fulfill({ status: failure, json: { code: 'request_failed' } });
        const q = args.get('q');
        const mode = args.get('mode');
        const matching = records.filter(row =>
          (row.deviceId || args.get('includeHub') === 'true') &&
          (!args.has('device') || args.get('device') === row.deviceId) &&
          (!args.has('status') || args.get('status').split(',').includes(row.status)) &&
          (mode === 'all' || mode === row.mode) && (!q || row.targetSummary.includes(q)));
        if (['created_asc', 'duration_desc'].includes(args.get('sort'))) matching.reverse();
        const limit = Number(args.get('limit'));
        const index = matching.findIndex(row => row.id === args.get('anchor'));
        const last = Math.max(1, Math.ceil(matching.length / limit));
        const page = index < 0 ? Math.min(Number(args.get('page')), last) : Math.floor(index / limit) + 1;
        return route.fulfill({ json: { jobs: matching.slice((page - 1) * limit, page * limit), total: matching.length, page } });
      }
      const selected = records.find(row => pathname.endsWith('/' + row.id));
      if (selected) return route.fulfill({ json: {
        ...selected.mode === 'sync' ? { call: selected }
          : { job: selected, events: [], eventsTruncated: false, lastSeq: 0, streamGeneration: 'one' },
        result: { stdout: 'result ' + selected.id, stderr: '', exit_code: selected.exitCode },
      } });
      return route.fulfill({ status: 404 });
    });
    const layout = () => tab.evaluate(() => ['.page-heading', '.execution-toolbar > .search-field',
      '.jobs-device-select', '.jobs-table-head', '#jobs-list'].map(selector => {
      const { x, y, width } = document.querySelector(selector).getBoundingClientRect();
      return [x, y, width];
    }));
    const waitForSelection = async (id, page) => {
      await detail.getByText('result ' + id, { exact: true }).waitFor();
      await tab.waitForFunction(({ id, page }) => {
        const row = document.querySelector('.job-list-item[aria-current]');
        if (!row || !row.textContent.includes('module-' + id.split('_')[1].padStart(3, '0'))) return false;
        const list = row.parentElement.getBoundingClientRect();
        const rect = row.getBoundingClientRect();
        return document.querySelector('.execution-page-picker select')?.value === String(page)
          && rect.top >= list.top - 1 && rect.bottom <= list.bottom + 1;
      }, { id, page });
    };
    const nav = path => tab.locator('.nav-link[href="' + path + '"]');
    const visitVersions = async () => {
      await nav('/versions').click();
      await tab.waitForURL(origin + '/versions');
      await tab.locator('.versions-page').waitFor();
      await list.waitFor({ state: 'detached' });
    };
    const waitForReturn = async name => {
      await detail.waitFor({ state: 'detached' });
      await tab.waitForFunction(name => {
        const row = document.querySelector('.job-list-item[aria-current]');
        if (!row || row !== document.activeElement || !row.textContent.includes(name)) return false;
        const list = row.parentElement.getBoundingClientRect();
        const rect = row.getBoundingClientRect();
        return rect.top >= list.top - 1 && rect.bottom <= list.bottom + 1;
      }, name);
    };
    const list = tab.locator('#jobs-list');
    const empty = list.locator('.empty-state');
    const busy = tab.locator('.jobs-page .page-frame-body[aria-busy="true"]');
    const waitForEmpty = async kind => {
      const name = kind === 'jobs' ? '暂无执行记录' : '当前筛选下没有执行记录';
      await list.locator('[data-empty-kind="' + kind + '"]').getByRole('heading', { name, exact: true }).waitFor();
      check(!await pager.count() && !await empty.getByRole('button').count(),
        'Empty list showed pagination or duplicated filter controls');
    };
    const verifyEmptyRefresh = async kind => {
      await waitForEmpty(kind);
      const beforeRefresh = requests.length;
      failure = 503;
      await button('刷新').click();
      await button('重试').waitFor();
      check(requests.length === beforeRefresh + 2 && !await empty.count() && !await pager.count() &&
        !await tab.getByRole('alert').locator('time').count(), 'Failed empty refresh showed a normal result or skipped retry');
      failure = 0;
      await button('重试').click();
      await waitForEmpty(kind);
      check(!await tab.getByRole('alert').count(), 'Successful retry left an error above an empty list');
    };
    const limitSelect = pager.getByRole('combobox', { name: '每页条数' });
    const pageSelect = pager.getByRole('combobox', { name: '页码' });
    const statusSelect = tab.getByRole('combobox', { name: /状态/ });
    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' });
    await tab.goto(origin + '/admin/dashboard');
    await tab.locator('.dashboard-stat').first().waitFor();
    const initial = Promise.withResolvers();
    hold = initial.promise;
    try {
      await nav('/jobs').click();
      await busy.locator('#jobs-list [data-loading-kind="list"]').waitFor();
      check(await tab.locator('.jobs-page .page-heading').isVisible() && await search.isVisible() &&
        await tab.locator('.jobs-table-head').isVisible() && !await empty.count() && !await pager.count(),
        'Missing execution controls or leaked an empty result before the first read');
    } finally {
      initial.resolve();
    }
    await waitForCount(200);
    await limitSelect.selectOption('50');
    await rows.nth(49).waitFor();
    await pageSelect.selectOption('2');
    await rows.first().filter({ hasText: 'module-051' }).waitFor();
    await visitVersions();
    await tab.goBack();
    await tab.waitForURL(origin + '/jobs');
    await rows.first().filter({ hasText: 'module-051' }).waitFor();
    check(await rows.count() === 50 && await limitSelect.inputValue() === '50' && await pageSelect.inputValue() === '2' &&
      !await detail.count() && !await current.count(), 'Lost unfiltered page 2 or selected a record on return');
    await statusSelect.selectOption('succeeded');
    await waitForCount(160);
    const searched = tab.waitForResponse(response => new URL(response.url()).searchParams.get('q') === 'shared/modules');
    await search.fill('shared/modules');
    await searched;
    await tab.locator('.jobs-table-head button').last().click();
    await rows.first().filter({ hasText: 'module-199' }).waitFor();
    await pageSelect.selectOption('2');
    await rows.first().filter({ hasText: 'module-137' }).waitFor();
    const listUrl = tab.url();
    const top = await list.evaluate(list => list.scrollTop = 650);
    const verifyList = async (expectedTop = top) => {
      await tab.waitForURL(listUrl);
      await rows.first().filter({ hasText: 'module-137' }).waitFor();
      check(await rows.count() === 50 && await limitSelect.inputValue() === '50' && await pageSelect.inputValue() === '2',
        'Lost page size or page number on return');
      check(await statusSelect.inputValue() === 'succeeded' && await search.inputValue() === 'shared/modules' &&
        requests.at(-1).get('sort') === 'duration_desc', 'Lost status, keyword or order on return');
      check(!await tab.evaluate(() => (decodeURIComponent(location.href) + JSON.stringify(history.state)).includes('shared/modules')),
        'Search leaked into history');
      check(await list.evaluate(list => list.scrollTop) === expectedTop, 'Lost list scroll position on return');
    };
    await visitVersions();
    await tab.goBack();
    await verifyList();
    check(!await detail.count() && !await current.count(), 'Unselected list came back with a selection');
    await rows.filter({ hasText: 'module-117' }).click();
    await waitForSelection('job_117', 2);
    await button('下一条记录').click();
    await waitForSelection('call_116', 2);
    await rows.filter({ hasText: 'module-114' }).click();
    await waitForSelection('call_114', 2);
    await button('上一条记录').click();
    await waitForSelection('call_116', 2);
    const detailUrl = tab.url();
    await tab.goBack();
    await waitForReturn('module-116');
    await verifyList();
    await tab.goForward();
    await tab.waitForURL(detailUrl);
    await waitForSelection('call_116', 2);
    await button('返回列表').click();
    await waitForReturn('module-116');
    await verifyList();
    await visitVersions();
    await tab.goBack();
    await waitForReturn('module-116');
    await verifyList();
    await list.evaluate(list => { list.scrollTop = 1450; });
    await visitVersions();
    await tab.goBack();
    await verifyList(1450);
    check(!await current.evaluate(row => row === document.activeElement), 'Focused a row outside the restored viewport');
    await tab.goBack();
    await tab.waitForURL(origin + '/admin/dashboard');
    await tab.locator('.dashboard-stat').first().waitFor();

    // The desktop list stays interactive next to the detail. Its restored URL must include later filter edits.
    const deviceSelect = tab.locator('.jobs-device-select');
    await nav('/jobs').click();
    await deviceSelect.selectOption('workstation');
    await waitForCount(134);
    await rows.first().click();
    await waitForSelection('job_1', 1);
    await deviceSelect.selectOption('');
    await waitForCount(200);
    await statusSelect.selectOption('succeeded');
    await waitForCount(160);
    await button('异步作业').click();
    await waitForCount(80);
    await rows.filter({ hasText: 'module-003' }).click();
    await waitForSelection('job_3', 1);
    const selectedUrl = tab.url();
    const filteredUrl = origin + '/jobs?status=succeeded&mode=async';
    await tab.goBack();
    await tab.waitForURL(filteredUrl);
    await waitForReturn('module-003');
    check(await deviceSelect.inputValue() === '' && await statusSelect.inputValue() === 'succeeded' &&
      await button('异步作业').getAttribute('aria-pressed') === 'true', 'Returned to stale filters around a different device');
    await tab.goForward();
    await tab.waitForURL(selectedUrl);
    await waitForSelection('job_3', 1);
    await tab.reload();
    await waitForSelection('job_3', 1);
    await button('返回列表').click();
    await tab.waitForURL(filteredUrl);
    await waitForReturn('module-003');
    await tab.goBack();
    await tab.waitForURL(origin + '/admin/dashboard');
    await tab.locator('.dashboard-stat').first().waitFor();

    role = 'user';
    await tab.setViewportSize({ width: 390, height: 844 });
    await tab.goto(origin + '/devices');
    await nav('/jobs').click();
    await waitForCount(200);
    await rows.nth(19).click();
    await waitForSelection('call_20', 1);
    await button('下一条记录').click();
    await waitForSelection('job_21', 2);
    await tab.goBack();
    await tab.waitForURL(origin + '/jobs');
    await waitForReturn('module-021');
    await tab.goForward();
    await tab.waitForURL(origin + '/jobs?job=job_21');
    await waitForSelection('job_21', 2);
    await tab.locator('.side-drawer-close').click();
    await waitForReturn('module-021');
    await tab.goBack();
    await tab.waitForURL(origin + '/devices');
    await tab.locator('.device-page').waitFor();

    // A pasted link has no list entry behind it. Dismiss in place without losing the real origin.
    await tab.goto(origin + '/jobs?job=job_21');
    await waitForSelection('job_21', 2);
    await tab.keyboard.press('Escape');
    await tab.waitForURL(origin + '/jobs');
    await waitForReturn('module-021');
    await tab.goBack();
    await tab.waitForURL(origin + '/devices');
    await tab.locator('.device-page').waitFor();

    await tab.setViewportSize({ width: 1366, height: 768 });
    const verifyDenied = async (enter, path = '/api/jobs') => {
      const permission = Promise.withResolvers();
      const requested = tab.waitForRequest(request => new URL(request.url()).pathname === path);
      denied = { path, wait: permission.promise };
      try {
        await enter();
        await requested;
        if (path === '/api/jobs') {
          await tab.locator('.jobs-placeholder').waitFor();
          check(!await rows.count() && !await detail.count(), 'Showed cached execution data before rechecking access');
        } else {
          await detail.waitFor();
          check(!await detail.getByText('result job_1').count(), 'Showed cached output before rechecking detail access');
        }
      } finally {
        permission.resolve();
      }
      await button('重试').waitFor();
      check(!await rows.count() && !await detail.count() && !await empty.count() && !await pager.count(),
        'Restored execution data or a normal empty list after access was denied');
      denied = undefined;
    };
    await nav('/jobs').click();
    await waitForCount(200);
    await visitVersions();
    await verifyDenied(() => nav('/jobs').click());
    await button('重试').click();
    await waitForCount(200);
    await search.fill('module-001');
    await waitForCount(1);
    await rows.first().click();
    await waitForSelection('job_1', 1);
    await visitVersions();
    await verifyDenied(() => tab.goBack());
    await visitVersions();
    await tab.goBack();
    await waitForCount(200);
    check(await search.inputValue() === '' && !requests.at(-1).has('q'), 'Restored search after access was denied');
    await waitForSelection('job_1', 1);
    await visitVersions();
    await verifyDenied(() => tab.goBack(), '/api/jobs/job_1');

    await tab.goto(origin + '/jobs');
    await waitForCount(200);
    check(!await detail.count() && await rows.count() === 20, 'A fresh list must start unselected with 20 records');
    const geometry = [];
    for (const colorScheme of ['light', 'dark']) {
      await tab.emulateMedia({ colorScheme });
      await tab.locator('html[data-theme=' + colorScheme + ']').waitFor();
      for (const width of [320, 360, 390, 480, 768, 980, 1088, 1200, 1366, 1440]) {
        await tab.setViewportSize({ width, height: width < 768 ? 844 : 768 });
        await tab.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
        const result = await tab.evaluate(() => {
          const list = document.getElementById('jobs-list').getBoundingClientRect();
          const rows = [...document.querySelectorAll('.job-list-item')];
          const pager = document.querySelector('.execution-pagination').getBoundingClientRect();
          const search = document.querySelector('.execution-toolbar input[type="search"]');
          const style = getComputedStyle(search);
          const ctx = document.createElement('canvas').getContext('2d');
          ctx.font = style.font;
          const space = search.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
          if (ctx.measureText(search.placeholder).width > space || !document.querySelector('.execution-range').clientWidth)
            throw new Error('Search hint or count hidden at ' + innerWidth + 'px, available ' + space);
          const overflow = [...document.querySelectorAll('main, .execution-toolbar, .execution-pagination, #jobs-list, .job-list-item')]
            .filter(el => el.scrollWidth > el.clientWidth + 1).map(el => el.className);
          const visible = rows.filter(el => el.getBoundingClientRect().bottom <= list.bottom + 1).length;
          const distinct = rows.slice(0, 6).every((row, i) => {
            const tail = row.querySelector('.jobs-tail');
            const node = tail.querySelector('bdi').firstChild;
            const offset = node.textContent.indexOf('module-00' + (i + 1));
            const range = document.createRange();
            range.setStart(node, offset);
            range.setEnd(node, offset + 10);
            return range.getBoundingClientRect().left >= tail.getBoundingClientRect().left;
          });
          return { visible, distinct, overflow, pager: pager.bottom <= innerHeight && pager.top >= list.bottom - 1 };
        });
        check(!result.overflow.length && result.pager, width + ' overflow or clipped footer ' + JSON.stringify(result));
        if (width === 1366 || width === 390) {
          check(result.distinct && result.visible >= (width === 390 ? 6 : 9), 'Missing target suffix or too few rows ' + JSON.stringify(result));
          geometry.push([colorScheme, width, result.visible]);
        }
      }
    }
    await tab.setViewportSize({ width: 1366, height: 768 });
    const original = JSON.stringify(await layout());
    const hubLabel = tab.locator('.execution-hub');
    await hubLabel.click();
    await waitForCount(208);
    await button('异步作业').click();
    await waitForCount(100);
    check(await checkbox.isDisabled() && !await checkbox.isChecked(), 'Hub should be disabled for async');
    await statusSelect.selectOption('pending_approval');
    await waitForEmpty('search');
    await button('同步调用').click();
    await waitForCount(108);
    check(await checkbox.isChecked() && await statusSelect.inputValue() === 'pending_approval', 'Paused conditions were not retained');
    await button('异步作业').click();
    await waitForEmpty('search');
    check(JSON.stringify(await layout()) === original, 'Toolbar or first result shifted across empty filters');
    await button('全部模式').click();
    await statusSelect.selectOption('all');
    await waitForCount(208);
    await statusSelect.focus();
    await tab.keyboard.press('Tab');
    check(await checkbox.evaluate(el => document.activeElement === el), 'Tab missed Hub control');
    await checkbox.press('Space');
    await waitForCount(200);
    await rows.nth(19).click();
    await waitForSelection('call_20', 1);
    const durationSort = tab.locator('.jobs-table-head button').last();
    const crossing = Promise.withResolvers();
    hold = crossing.promise;
    try {
      await button('下一条记录').click();
      await busy.locator('.jobs-results[inert]').waitFor();
      await durationSort.click();
      await waitForSelection('call_20', 10);
      check(requests.at(-1).get('anchor') === 'call_20', 'Changing sort inherited an unfinished page boundary');
    } finally {
      crossing.resolve();
    }
    await tab.locator('.jobs-table-head button').first().click();
    await waitForSelection('call_20', 1);
    await button('下一条记录').click();
    await waitForSelection('job_21', 2);
    await button('上一条记录').click();
    await waitForSelection('call_20', 1);
    records.unshift(record(0));
    await button('刷新').click();
    await waitForSelection('call_20', 2);
    await button('上一条记录').click();
    await waitForSelection('job_19', 1);
    await button('加宽详情').click();
    await tab.locator('.jobs-layout[data-wide]').waitFor();
    await button('返回列表').click();
    await current.filter({ hasText: 'module-019' }).waitFor();
    await durationSort.click();
    await rows.first().filter({ hasText: 'module-200' }).waitFor();
    check(await pageSelect.inputValue() === '1' && !requests.at(-1).has('anchor') && !await current.count(),
      'A dismissed detail pulled a new sort back to the old record');
    await pageSelect.selectOption('2');
    await rows.first().filter({ hasText: 'module-180' }).waitFor();
    await durationSort.click();
    await rows.first().filter({ hasText: 'module-000' }).waitFor();
    check(await pageSelect.inputValue() === '1' && requests.at(-1).get('sort') === 'duration_asc',
      'Changing direction sorted only the current page');
    await tab.locator('.jobs-table-head button').first().click();
    await range.waitFor();
    await search.fill('module-101');
    await waitForCount(1);
    await rows.first().click();
    await waitForSelection('job_101', 1);
    check(!tab.url().includes('module-101'), 'Free text leaked to the shareable URL');
    await button('清空关键词').click();
    await waitForCount(201);
    await waitForSelection('job_101', 6);
    for (const [limit, page] of [[50, 3], [100, 2], [20, 6]]) {
      await pager.getByRole('combobox', { name: '每页条数' }).selectOption(String(limit));
      await waitForSelection('job_101', page);
    }
    await tab.locator('.jobs-table-head button').last().click();
    await waitForSelection('job_101', 5);
    check(requests.at(-1).get('sort') === 'duration_desc', 'Duration order did not reach the server');
    await tab.locator('.jobs-device-select').selectOption('linux-dev');
    await detail.waitFor({ state: 'detached' });
    await current.waitFor({ state: 'detached' });
    await statusSelect.selectOption('failed');
    await waitForCount(14);
    await search.fill('no-match');
    check(!await rows.count() && await list.locator('.job-list-item').count() === 14 && await pager.isVisible(),
      'Debounce cleared the list or left stale results interactive');
    await verifyEmptyRefresh('search');
    check(await search.inputValue() === 'no-match' && await button('清空关键词').count() === 1,
      'Refresh lost the keyword or duplicated its clear button');
    await button('清空关键词').click();
    await rows.first().waitFor();
    check(await statusSelect.inputValue() === 'failed' && await tab.locator('.jobs-device-select').inputValue() === 'linux-dev' &&
      await search.evaluate(input => input === document.activeElement), 'Clearing search lost focus or reset other filters');
    await tab.goto(origin + '/jobs?status=pending_approval');
    await waitForEmpty('search');
    const resetStatus = Promise.withResolvers();
    hold = resetStatus.promise;
    try {
      await statusSelect.selectOption('all');
      await busy.locator('.jobs-placeholder').waitFor();
      check(!await empty.count(), 'Clearing a filter reported an empty history before the response');
    } finally {
      resetStatus.resolve();
    }
    await waitForCount(201);
    await pager.getByRole('combobox', { name: '页码' }).selectOption('11');
    await waitForCount(201);
    check(await rows.count() === 1 && await button('下一页').isDisabled(), 'Last page bounds');
    const [removed] = records.splice(200, 1);
    await button('刷新').click();
    await waitForCount(200);
    check(await pageSelect.inputValue() === '10' && await rows.count() === 20 && !await empty.count(),
      'Losing the last record on a page should show the previous page');
    records.splice(200, 0, removed);
    await button('第 1 页').click();
    await rows.nth(19).waitFor();
    let release;
    const started = tab.waitForRequest(request => new URL(request.url()).pathname === '/api/jobs');
    hold = new Promise(resolve => { release = resolve; });
    const refreshIcon = await button('刷新').locator('svg').elementHandle();
    const colors = button => button.evaluate(el => [getComputedStyle(el).color, getComputedStyle(el).backgroundColor].join());
    const idleColors = await colors(button('刷新'));
    await button('同步调用').click();
    await started;
    await busy.locator('.jobs-results[inert]').waitFor();
    check(!await rows.count() && await list.locator('.job-list-item').count() === 20 && await pager.isVisible() &&
      !await list.locator('.loading-state').count() && JSON.stringify(await layout()) === original,
      'Loading a filter cleared the list, enabled stale results or changed its geometry');
    check(await refreshIcon.evaluate(el => el.isConnected) && await colors(button('刷新')) === idleColors,
      'A filter swapped the refresh icon or flashed its disabled colors');
    await button('异步作业').click();
    await waitForCount(100);
    release();
    await tab.locator('.job-list-item').first().filter({ hasText: 'module-001' }).waitFor();
    await rows.nth(19).click();
    await waitForSelection('job_39', 1);
    failure = 503;
    const refresh = Promise.withResolvers();
    hold = refresh.promise;
    try {
      await button('刷新').click();
      await busy.waitFor();
      check(await rows.count() === 20 && !await list.locator('.loading-state').count(),
        'Refreshing the same scope replaced the last successful records');
    } finally {
      refresh.resolve();
    }
    const snapshot = tab.getByRole('alert').filter({ hasText: /上次成功读取于 \d{4}/ }).locator('time');
    await snapshot.waitFor();
    await waitForSelection('job_39', 1);
    failure = 0;
    await button('重试').click();
    await snapshot.waitFor({ state: 'detached' });
    await tab.setViewportSize({ width: 390, height: 844 });
    const drawer = tab.getByRole('dialog');
    await drawer.waitFor();
    failure = 400;
    await button('下一条记录').click();
    await drawer.getByRole('button', { name: '重试' }).waitFor();
    failure = 0;
    await button('重试').click();
    await waitForSelection('job_41', 2);
    await tab.keyboard.press('Escape');
    await waitForReturn('module-041');
    check(await pageSelect.inputValue() === '2' && await tab.locator('.execution-mode-select').inputValue() === 'async',
      'Closing the drawer lost the filtered page');
    await tab.locator('.execution-mode-select').selectOption('all');
    await waitForCount(201);
    await tab.emulateMedia({ forcedColors: 'active' });
    await button('筛选').click();
    await status.press('Tab');
    check(await checkbox.evaluate(el => document.activeElement === el && getComputedStyle(el).appearance !== 'none'),
      'Mobile forced-colors checkbox must retain a native focus target');
    const beforeDraft = requests.length;
    await checkbox.press('Space');
    check(await checkbox.isChecked() && requests.length === beforeDraft, 'Mobile Space should change only the filter draft');
    await hubLabel.click();
    check(!await checkbox.isChecked() && requests.length === beforeDraft, 'Mobile label should change only the filter draft');
    await hubLabel.click();
    await button('查看结果').click();
    await waitForCount(209);
    const mobileFilters = tab.locator('.execution-filter-button');
    await mobileFilters.click();
    await status.selectOption('active');
    await tab.locator('.jobs-device-select').selectOption('workstation');
    await button('查看结果').click();
    await waitForEmpty('search');
    await tab.locator('.execution-mode-select').selectOption('sync');
    await waitForCount(67);
    const applied = tab.locator('.execution-filter-summary');
    check(!requests.at(-1).has('status') && await mobileFilters.locator('strong').innerText() === '2' &&
      !(await applied.innerText()).includes('进行中'), 'Counted an async-only condition as active in sync mode');
    await tab.locator('.execution-mode-select').selectOption('all');
    await waitForEmpty('search');
    check((await applied.innerText()).includes('进行中'), 'Lost a paused condition when restoring mixed mode');
    await applied.getByRole('button', { name: '移除状态「进行中」' }).click();
    await waitForCount(134);
    check(requests.at(-1).get('device') === 'workstation' && requests.at(-1).get('includeHub') === 'true',
      'Removing a status also removed the device or Hub condition');
    await applied.getByRole('button', { name: '移除设备「workstation」' }).click();
    await waitForCount(209);
    await applied.getByRole('button', { name: '不含 Hub 控制面' }).click();
    await waitForCount(201);
    await pager.getByRole('combobox', { name: '页码' }).selectOption('1');
    await rows.nth(19).filter({ hasText: 'module-019' }).click();
    await waitForSelection('job_19', 1);
    failure = 403;
    await button('下一条记录').click();
    await drawer.waitFor({ state: 'hidden' });
    await button('重试').waitFor();
    check(!await list.locator('.job-list-item').count() && !await detail.count(), 'Revoked scope retained a record');
    failure = 400;
    await tab.locator('.execution-mode-select').selectOption('async');
    await button('重试').waitFor();
    check(!await list.locator('.job-list-item').count(), 'Switching to a cached filter resurrected data after a denial');
    failure = 0;
    records.length = 0;
    await tab.goto(origin + '/jobs');
    await verifyEmptyRefresh('jobs');
    check(!await detail.count() && !await tab.locator('.jobs-inspector').count(), 'Empty list opened an inspector');
    check(!errors.length, errors.join(', '));
    return geometry;
  } catch (error) {
    throw new Error(error.message + ' at ' + tab.url() + ' · requests ' + requests.slice(-4).join(' | ') + ' · ' + errors.join());
  } finally {
    await tab.close();
  }
}
