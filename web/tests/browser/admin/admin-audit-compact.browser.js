// Serve the Console locally, then run playwright-cli run-code --filename=tests/browser/admin/admin-audit-compact.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(6000);
  const assert = (ok, message) => { if (!ok) throw new Error(message); };
  const failures = [];
  const requests = [];
  const measurements = [];
  const start = Date.parse('2026-12-20T08:00:00Z');
  const stamp = minutes => new Date(start + minutes * 60000).toISOString();
  const bounds = { finishedFrom: stamp(0), finishedTo: stamp(1440) };
  const audit = origin + '/admin/audit?kind=jobs&mode=async&status=failed&' + new URLSearchParams(bounds);
  const owner = { ownerUserId: 'owner', ownerDisplayName: 'Alice' };
  const rows = Array.from({ length: 257 }, (_, i) => ({
    ...owner, mode: 'async', id: 'job_' + (i + 1), deviceId: 'pc', toolName: 'audit_' + (i + 1),
    status: i < 58 ? 'failed' : i < 103 ? 'succeeded' : i < 107 ? 'cancelled' : 'succeeded',
    grantId: 'grant', clientId: 'client', clientName: 'CLI', timeoutSeconds: 30, execMs: i + 100,
    // Within the sampled interval, the first job submitted was the last to finish.
    createdAt: stamp(-1000 - i), finishedAt: stamp(i < 107 ? i : -i),
  }));
  const key = { finished: 'finishedAt', created: 'createdAt', duration: 'execMs' };
  const button = name => tab.getByRole('button', { name, exact: true });
  const first = tab.locator('.audit-jobs tbody tr.admin-call-row').first();
  const firstTool = first.locator('td[data-field="toolName"]');
  const sort = tab.getByRole('combobox', { name: 'Sort executions' });
  const next = () => tab.locator('.execution-page-controls > button').last().click();
  const frames = () => tab.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  const checkFirst = async id => {
    await firstTool.getByText('audit_' + id, { exact: true }).waitFor();
    await frames();
  };
  const isAudit = req => new URL(req.url()).pathname === '/api/admin/audit/jobs';
  const oneRead = async (action, expected, firstID) => {
    const before = requests.length;
    await Promise.all([tab.waitForResponse(isAudit), action()]);
    await checkFirst(firstID);
    const received = requests.slice(before);
    assert(received.length === 1, 'One action sent multiple requests: ' + JSON.stringify(received));
    const actual = received[0];
    for (const [key, value] of Object.entries(expected)) {
      assert(actual[key] === value, 'Wrong ' + key + ': ' + JSON.stringify(actual));
    }
  };
  tab.on('pageerror', error => failures.push(error.message));
  // Include aborted requests to catch an intermediate page-one read using the old filters.
  tab.on('request', request => {
    if (isAudit(request)) requests.push(Object.fromEntries(new URL(request.url()).searchParams));
  });
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget { close() {} };
    });
    await tab.route('**/api/**', route => {
      const { pathname, searchParams } = new URL(route.request().url());
      const json = value => route.fulfill({ json: value });
      if (route.request().method() !== 'GET') failures.push('Unexpected write: ' + pathname);
      if (pathname === '/api/session') return json({
        userId: 'admin', role: 'admin', authMode: 'proxy_header', authMethod: 'proxy_header',
        authScope: 'a'.repeat(43), devices: [], pendingApprovalCount: 0,
      });
      if (pathname === '/api/admin/users') return json({ users: [
        { userId: 'owner', displayName: 'Alice', username: 'alice', proxyUsername: 'alice' },
      ] });
      if (pathname === '/api/admin/audit/devices') return json({ devices: [
        { ...owner, id: 'pc', enabled: true, online: true, offlineSince: null, createdAt: stamp(-2000) },
      ] });
      if (pathname === '/api/admin/audit/tokens') return json({ tokens: [
        { ...owner, id: 'token', grantId: 'grant', name: 'Audit PAT', createdAt: stamp(-2000) },
      ] });
      if (!isAudit(route.request())) {
        failures.push('Unexpected route: ' + pathname);
        return route.fulfill({ status: 404 });
      }
      const p = Object.fromEntries(searchParams);
      const bounded = Boolean(p.finishedFrom);
      const [field, direction] = p.sort.split('_');
      if (p.mode !== 'async' || p.includeHub || (field !== 'duration' && field !== (bounded ? 'finished' : 'created')) ||
          (bounded && (p.finishedFrom !== bounds.finishedFrom || p.finishedTo !== bounds.finishedTo))) {
        failures.push('Inconsistent audit scope: ' + JSON.stringify(p));
      }
      const matched = rows.filter(row => (!p.status || row.status === p.status)
        && (!p.device || row.deviceId === p.device) && (!p.userId || row.ownerUserId === p.userId)
        && (!p.q || row.toolName.includes(p.q))
        && (!bounded || (row.finishedAt >= p.finishedFrom && row.finishedAt <= p.finishedTo)));
      const column = key[field];
      matched.sort((a, b) => (a[column] < b[column] ? -1 : 1) * (direction === 'desc' ? -1 : 1));
      const index = matched.findIndex(row => row.id === p.anchor);
      const n = index < 0 ? Number(p.page) : Math.floor(index / Number(p.limit)) + 1;
      return json({ ...(bounded ? bounds : {}), page: n, total: matched.length, jobs: matched.slice((n - 1) * p.limit, n * p.limit) });
    });
    for (const [width, height, font, zh, colorScheme] of [
      [320, 640, 16, true, 'light'], [320, 640, 16, false, 'dark'], [360, 640, 16, false, 'light'],
      [375, 667, 16, true, 'dark'], [390, 844, 16, true, 'light'], [320, 640, 20, true, 'dark'],
      [640, 320, 20, false, 'light'], [844, 390, 20, true, 'dark'],
    ]) {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      await tab.goto(audit);
      if (zh) {
        await button('Switch language').click();
        await button('简体中文').click();
        await tab.locator('html[lang="zh-CN"]').waitFor();
      }
      if (font > 16) await tab.addStyleTag({ content: 'html { font-size:' + font + 'px !important; }' });
      await checkFirst(58);
      const status = tab.locator('.execution-filter-summary button');
      assert(await status.innerText() === (zh ? '失败' : 'Failed'), 'Missing current status');
      const endpoints = await tab.locator('.audit-finished-times time').evaluateAll(nodes => nodes.map(el => el.dateTime));
      assert(endpoints.join(',') === Object.values(bounds).join(','), 'Missing interval');
      if (font > 16) await first.scrollIntoViewIfNeeded();
      const geometry = await first.evaluate(el => {
        const scroll = el.closest('[data-page-scroll]');
        const box = scroll.getBoundingClientRect();
        const time = el.querySelector('[data-field="finishedAt"]');
        const targets = document.querySelectorAll('main,[data-page-scroll],.audit-controls,.audit-scope,.execution-pagination,.audit-finished-window,.audit-finished-times');
        return {
          available: Math.round(box.height), height: Math.round(el.getBoundingClientRect().height),
          count: [...el.parentElement.rows].filter(row => {
            const r = row.getBoundingClientRect();
            return r.top >= box.top - 1 && r.bottom <= box.bottom + 1;
          }).length,
          clipped: time.scrollWidth > time.clientWidth + 1,
          overflow: [...targets].filter(n => n.scrollWidth > n.clientWidth + 1).map(n => n.className),
        };
      });
      assert(geometry.count >= 1 && !geometry.clipped && !geometry.overflow.length, width + '×' + height + ': ' + JSON.stringify(geometry));
      measurements.push([width, height, font, geometry.available, geometry.height, geometry.count]);
      const detail = first.locator('.admin-audit-expand-btn');
      await detail.press('Enter');
      const drawer = tab.getByRole('dialog');
      await drawer.locator('.audit-identifiers > summary').click();
      await drawer.getByText('job_58', { exact: true }).waitFor();
      await tab.keyboard.press('Escape');
      await drawer.waitFor({ state: 'hidden' });
      assert(await detail.evaluate(el => el === document.activeElement), 'Closing detail lost its trigger');
      await oneRead(next, { ...bounds, page: '2', sort: 'finished_desc', anchor: undefined }, 38);
      assert(await first.evaluate(el => {
        const box = el.closest('[data-page-scroll]').getBoundingClientRect();
        const r = el.getBoundingClientRect();
        return r.top >= box.top - 1 && r.bottom <= box.bottom + 1;
      }), 'Pagination left the first row hidden at ' + width);
      if (width < 390 && height > width) {
        await tab.locator('.audit-scope > .search-field input').waitFor();
        await tab.locator('.audit-scope > select').waitFor();
        await tab.locator('.audit-options-toggle').click();
        await tab.locator('.audit-sort').waitFor();
      }
    }

    await tab.setViewportSize({ width: 390, height: 844 });
    await tab.goto(audit + '&userId=owner&device=pc');
    await checkFirst(58);
    assert(await button('Reset all').count() === 1, 'Ambiguous full reset');
    await next();
    await checkFirst(38);
    await next();
    await checkFirst(18);
    await oneRead(() => button('Remove status filter “Failed”').click(), {
      ...bounds, page: '1', status: undefined, userId: 'owner', device: 'pc', mode: 'async', sort: 'finished_desc',
    }, 107);
    await tab.getByText('Matched 107 · Showing 20').waitFor();
    await oneRead(() => button('Remove device filter “pc”').click(), {
      ...bounds, device: undefined, userId: 'owner', status: undefined,
    }, 107);
    await next();
    await checkFirst(87);
    await tab.locator('.audit-options-toggle').click();
    await tab.locator('.execution-filter-button').click();
    const filters = tab.getByRole('dialog');
    await filters.getByRole('combobox').selectOption('failed');
    await filters.getByRole('textbox').fill('pc');
    await oneRead(() => button('Show results').click(), { ...bounds, page: '1', userId: 'owner', device: 'pc', status: 'failed' }, 58);
    await next();
    await checkFirst(38);
    const before = requests.length;
    await button('Reset all').click();
    const confirmation = tab.getByRole('alertdialog');
    await confirmation.getByText(/async jobs for all users over the full retention period/).waitFor();
    await tab.keyboard.press('Escape');
    await confirmation.waitFor({ state: 'hidden' });
    assert(before === requests.length && await firstTool.innerText() === 'audit_38', 'Cancelled reset issued a read');
    await button('Reset all').click();
    await oneRead(() => button('Show all async jobs').click(), {
      mode: 'async', userId: undefined, device: undefined, status: undefined,
      finishedFrom: undefined, finishedTo: undefined, page: '1', sort: 'created_desc',
    }, 1);
    await tab.getByText('Matched 257 · Showing 20').waitFor();

    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.goto(audit);
    await checkFirst(58);
    await tab.locator('.audit-options-toggle').click();
    assert(await sort.inputValue() === 'finished_desc', 'Default sort used the wrong time column');
    await oneRead(() => sort.selectOption('finished_asc'), { ...bounds, sort: 'finished_asc', page: '1' }, 1);
    await oneRead(next, { ...bounds, sort: 'finished_asc', page: '2' }, 21);
    assert(await first.locator('[data-field="finishedAt"] time').getAttribute('datetime') === rows[20].finishedAt, 'Displayed submission time');
    await tab.getByRole('tab', { name: 'Access tokens' }).click();
    await tab.getByText('Audit PAT', { exact: true }).waitFor();
    await tab.getByRole('tab', { name: 'Executions' }).click();
    await checkFirst(21);
    assert(await sort.inputValue() === 'finished_asc', 'Returning to executions changed the time sort');
    await first.locator('.admin-audit-expand-btn').click();
    await button('Locate token Audit PAT').click();
    await tab.getByText('Audit PAT', { exact: true }).waitFor();
    await tab.goBack();
    await checkFirst(21);
    assert(await sort.inputValue() === 'finished_asc' && await first.getAttribute('data-current') === 'true'
      && requests.at(-1).anchor === 'job_21', 'Back from the linked credential lost the ordering or selection');
    await oneRead(next, { ...bounds, sort: 'finished_asc', page: '3' }, 41);
    await oneRead(() => button('Remove interval').click(), {
      sort: 'created_asc', page: '1', status: 'failed', finishedFrom: undefined, finishedTo: undefined,
    }, 58);
    assert(await first.locator('[data-field="createdAt"] time').getAttribute('datetime') === rows[57].createdAt, 'Wrong unbounded column');
    await oneRead(() => sort.selectOption('created_desc'), { sort: 'created_desc' }, 1);
    assert(!failures.length, failures.join(', '));
    return measurements;
  } finally {
    await tab.close();
  }
}
