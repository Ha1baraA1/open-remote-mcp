// Run with playwright-cli run-code --filename=tests/browser/admin/admin-audit-device.browser.js against a local Console.
async page => {
  const tab = await page.context().newPage();
  const origin = new URL(page.url()).origin;
  tab.setDefaultTimeout(6000);
  const failures = [];
  const assert = (ok, message) => { if (!ok) throw new Error(message); };
  tab.on('pageerror', error => failures.push(error.message));
  const owner = { ownerUserId: 'u-alice', ownerDisplayName: 'Alice' };
  const device = { ...owner, deviceId: 'pc', generation: 'gen-a_123', status: 'online' };
  const identity = { device: device.deviceId, userId: owner.ownerUserId, generation: device.generation };
  const stamp = hours => new Date(Date.parse('2026-12-22T08:00:00Z') + hours * 3600000).toISOString().replace('.000Z', '.123456789Z');
  const bounds = { finishedFrom: stamp(0), finishedTo: stamp(24) };
  const selection = { window: '24h', mode: 'async', sort: 'exceptionsDesc', ...identity };
  const dashboard = origin + '/admin/dashboard?' + new URLSearchParams(selection);
  const audit = origin + '/admin/audit?' + new URLSearchParams({ kind: 'jobs', mode: 'async', status: 'failed', ...bounds, ...identity });
  const tools = ['inspect_path', 'check_file', 'list_tree', 'copy_data', 'edit_file'].map((name, i) => ({
    name, hub: false, calls: 7, ok: i ? 3 : 2, nonzeroExit: 4, executorTimeout: 0, executorCancelled: 0,
    platformFailure: i ? 0 : 1, unclassified: 0, other: 0, truncated: 0, p95Ms: i + 100,
  }));
  const totals = { calls: 35, ok: 14, nonzeroExit: 20, exceptionCalls: 1, truncated: 0, p95Ms: 103 };
  const jobs = Array.from({ length: 20 }, (_, i) => ({
    ...owner, deviceId: device.deviceId, id: 'job_' + (i + 1), mode: 'async', status: 'failed',
    toolName: tools[i % tools.length].name, clientName: 'CLI', clientId: 'client', grantId: 'grant',
    timeoutSeconds: 30, execMs: 100 + i, createdAt: stamp(-1), finishedAt: stamp(24 - i),
  }));
  const oldJob = { ...jobs[0], id: 'job_past', toolName: 'previous_registration_tool' };
  const requests = [];
  const measured = [];
  let response = 'exact';
  const button = name => tab.getByRole('button', { name, exact: true });
  const scopeButton = tab.locator('.audit-registration:visible');
  const records = tab.locator('.audit-jobs .admin-call-row');
  const lockedOwner = tab.locator('.audit-scope select').first();
  const summary = tab.locator('.audit-summary');
  const tooltip = tab.getByRole('alertdialog');
  const drill = tab.locator('.dashboard-drilldown[href*="status=failed"]');
  const drawer = tab.getByRole('dialog');
  const keyword = tab.locator('.audit-scope > .search-field input');
  const frame = () => tab.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  const pageTop = () => tab.locator('main [data-page-scroll]').evaluate(el => el.scrollTop);
  const read = req => new URL(req.url()).pathname === '/api/admin/audit/jobs';
  const row = name => records.filter({ has: tab.getByText(name, { exact: true }) });
  const checkPinned = p => p.device === identity.device && p.userId === identity.userId && p.generation === identity.generation
    && p.finishedFrom === bounds.finishedFrom && p.finishedTo === bounds.finishedTo && p.mode === 'async' && !p.includeHub;
  tab.on('request', req => {
    if (read(req)) requests.push(Object.fromEntries(new URL(req.url()).searchParams));
  });
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget { close() {} };
    });
    await tab.route('**/api/**', route => {
      const { pathname, searchParams } = new URL(route.request().url());
      const p = Object.fromEntries(searchParams);
      const json = value => route.fulfill({ json: value });
      if (route.request().method() !== 'GET') failures.push('Write: ' + pathname);
      if (pathname === '/api/session') return json({
        userId: 'admin', authScope: 'a'.repeat(43), authMode: 'proxy_header', authMethod: 'proxy_header',
        role: 'admin', devices: [], pendingApprovalCount: 0,
      });
      if (pathname === '/api/admin/dashboard') {
        if (p.device !== identity.device || p.generation !== identity.generation || p.userId !== identity.userId ||
            p.window !== '24h' || p.devices !== 'true' || p.mode !== 'async') failures.push('Wrong dashboard: ' + searchParams);
        return json({
          sampledAt: stamp(24), processStartedAt: stamp(-72), version: 'v1.0.0', paused: false, maxMemoryRatio: 0.12,
          pendingAsync: 0, pendingSync: 0, activeCalls: 0, activeJobs: 0, orphanedJobs: 0, pendingResults: 0,
          totalDevices: 1, onlineDevices: 1, offlineDevices: 0, disabledDevices: 0, exceptionCalls: 1, totals, tools,
          retentionDays: 30, deviceStatsAvailable: true, deviceStats: {
            devices: [{ ...device, metrics: { ...totals, failedJobs: 20 } }], selected: device, hubCalls: 0, unattributedCalls: 0,
          },
          history: { ...bounds, buckets: Array.from({ length: 24 }, (_, i) => ({
            from: stamp(i), to: stamp(i + 1), calls: i < 11 ? 2 : 1, exceptionCalls: i === 4 ? 1 : 0,
          })) },
          jobs: [{ status: 'succeeded', completions: 14 }, { status: 'failed', completions: 20 }, { status: 'cancelled', completions: 1 }],
        });
      }
      if (pathname === '/api/admin/users') return json({ users: [{ ...owner, userId: owner.ownerUserId, displayName: 'Alice', username: 'alice', proxyUsername: 'alice' }] });
      if (pathname === '/api/admin/audit/devices') return json({ devices: [{ ...owner, id: 'pc', enabled: true, online: true, createdAt: stamp(-30) }] });
      if (!read(route.request())) {
        failures.push('Unexpected route: ' + pathname);
        return route.fulfill({ status: 404 });
      }
      if (!p.generation) return json({ ...(p.finishedFrom ? bounds : {}), jobs: [oldJob], total: 1, page: 1 });
      if (!checkPinned(p)) failures.push('Wrong registration query: ' + searchParams);
      if (response === 'changed') return route.fulfill({ status: 409, json: { code: 'device_changed' } });
      if (response === 'unavailable') return route.fulfill({ status: 503, json: { code: 'jobs_unavailable' } });
      if (response === 'rejected') return route.fulfill({ status: 400, json: { code: 'invalid_request' } });
      if (response === 'legacy') return json({ ...bounds, jobs: [oldJob], total: 1, page: 1 });
      if (response === 'mismatch') return json({ ...bounds, generation: 'old', jobs: [oldJob], total: 1, page: 1 });
      if (response === 'emptyLegacy') return json({ ...bounds, jobs: [], total: 0, page: 1 });
      const selected = jobs.filter(item => (!p.q || item.toolName === p.q) && (!p.status || p.status === item.status));
      const list = response === 'otherOwner' ? [{ ...oldJob, ownerUserId: 'u-other' }]
        : response === 'otherDevice' ? [{ ...oldJob, deviceId: 'pc2' }] : selected;
      return json({ ...bounds, generation: device.generation, jobs: list, total: list.length, page: 1 });
    });

    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.emulateMedia({ reducedMotion: 'reduce' });
    const open = async () => {
      await tab.goto(audit);
      await row('inspect_path').first().waitFor();
      assert(await records.count() === 20 && await lockedOwner.isDisabled(), 'Expected 20 device failures with a fixed owner');
      assert(!await records.locator('a[href*="/config"]').count(), 'A registration-specific row linked to an unverified device config');
    };
    await open();
    await scopeButton.click();
    await tooltip.getByText(/previous registrations/).waitFor();
    await tab.keyboard.press('Escape');
    await button('Remove interval').click();
    await tooltip.getByText(/previous registrations/).waitFor();
    await tab.keyboard.press('Escape');
    await tab.locator('.audit-options-toggle').click();
    await button('All modes').click();
    await tooltip.getByText(/previous registrations/).waitFor();
    await tab.keyboard.press('Escape');
    await button('Reset all').click();
    await tooltip.getByText(/registration restriction/).waitFor();
    await tab.keyboard.press('Escape');
    await tooltip.waitFor({ state: 'hidden' });
    assert(requests.length === 1 && checkPinned(requests[0]), 'Dismissed scope changes dispatched a query');
    await scopeButton.click();
    await button('Remove restriction').click();
    await row('previous_registration_tool').waitFor();
    const released = requests.at(-1);
    assert(requests.length === 2 && !released.generation && released.userId === identity.userId && released.device === identity.device
      && released.status === 'failed' && released.finishedFrom === bounds.finishedFrom && released.finishedTo === bounds.finishedTo
      && !await lockedOwner.isDisabled(), 'Unpinning changed independent filters');
    await open();
    await button('Remove interval').click();
    await button('Remove restriction and interval').click();
    await row('previous_registration_tool').waitFor();
    const retained = requests.at(-1);
    assert(!retained.generation && !retained.finishedFrom && !retained.finishedTo && retained.userId === identity.userId &&
      retained.device === identity.device && retained.status === 'failed', 'Removing interval left a partial registration');
    for (const failure of ['rejected', 'legacy', 'emptyLegacy', 'otherOwner', 'otherDevice', 'mismatch', 'changed']) {
      await open();
      const before = requests.length;
      response = failure;
      await button('Refresh').click();
      await tab.getByRole('alert').filter({ hasText: failure === 'changed' ? 'removed or replaced' : 'did not confirm this device' }).waitFor();
      assert(requests.length === before + 1 && checkPinned(requests.at(-1)) &&
        !await tab.locator('.audit-jobs, .execution-pagination, dialog[open]').count(), 'Stale or widened result after ' + failure);
      assert(await lockedOwner.locator('option:checked').innerText() === 'Name unavailable',
        'Kept a previously verified registration name after ' + failure);
      if (failure === 'changed') {
        response = 'unavailable';
        await button('Retry').click();
        await tab.getByRole('alert').filter({ hasNotText: 'removed or replaced' }).waitFor();
        assert(!await records.count(), 'A failed retry revived results from an old registration');
      }
      response = 'exact';
    }
    const initial = requests.length;
    for (const invalid of [audit.replace('&device=pc', ''), audit.replace('&userId=u-alice', ''),
      audit.replace('device=pc', 'device=PC'), audit.replace('gen-a_123', 'old%2Bother'), audit + '&generation=another',
      audit.replace('&finishedTo=', '&unknown='), audit.replace('mode=async', 'mode=all')]) {
      await tab.goto(invalid);
      await tab.getByRole('alert').filter({ hasText: 'Invalid device, owner' }).waitFor();
      assert(!await records.count() && requests.length === initial, 'Invalid registration queried the general list');
    }

    await tab.setViewportSize({ width: 390, height: 844 });
    await open();
    await tab.locator('.audit-options-toggle').click();
    await tab.locator('.execution-filter-button').click();
    await button('Reset these fields').click();
    await button('Show results').click();
    await tab.locator('.execution-filter-summary button').filter({ hasText: 'Failed' }).waitFor({ state: 'detached' });
    await row('inspect_path').first().waitFor();
    assert(checkPinned(requests.at(-1)) && !requests.at(-1).status && await lockedOwner.isDisabled(), 'Local reset removed the pinned device or user');

    for (const [width, height, zh, back] of [
      [1440, 900, false, 'browser'], [1366, 768, true, 'close'], [390, 844, true, 'browser'],
      [390, 844, false, 'escape'], [320, 640, true, 'close'], [320, 640, false, 'browser'],
    ]) {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ colorScheme: zh ? 'light' : 'dark' });
      await tab.goto(dashboard);
      if (zh) {
        await button('Switch language').click();
        await button('简体中文').click();
        await tab.locator('html[lang="zh-CN"]').waitFor();
      }
      await tab.locator('.dashboard-history .view-toggle button').first().click();
      const last = tab.locator('.dashboard-bars [role=radio]').last();
      await last.click();
      await drill.scrollIntoViewIfNeeded();
      await drill.focus();
      await frame();
      const originalTop = await pageTop();
      const before = requests.length;
      await drill.press('Enter');
      await row('inspect_path').first().waitFor();
      assert(await records.count() === 20 && requests.at(-1).status === 'failed' && checkPinned(requests.at(-1)), 'Device audit widened');
      const visible = await records.evaluateAll(rows => {
        const box = rows[0].closest('[data-page-scroll]').getBoundingClientRect();
        const targets = document.querySelectorAll('main, .audit-controls, .execution-filter-summary, .audit-finished-window, [data-page-scroll]');
        return {
          rows: rows.filter(row => {
            const r = row.getBoundingClientRect();
            return r.top >= box.top - 1 && r.bottom <= box.bottom + 1;
          }).length,
          overflow: [...targets].filter(el => el.scrollWidth > el.clientWidth + 1).map(el => el.className),
        };
      });
      measured.push([width, zh, visible.rows, back]);
      assert(visible.rows >= 1 && !visible.overflow.length, 'Device scope obscured results at ' + width + ': ' + JSON.stringify(visible));
      if (width < 600) {
        await tab.locator('.audit-options-toggle').click();
        await tab.locator('.execution-filter-button').click();
        assert(await drawer.locator('input[type="text"], input:not([type])').first().isDisabled(), 'Mobile editor unlocked the device');
        await drawer.getByRole('combobox').selectOption('cancelled');
        await tab.keyboard.press('Escape');
        await drawer.waitFor({ state: 'hidden' });
        assert(requests.length === before + 1, 'Mobile dismissal submitted a filter');
      }
      await keyword.fill('missing_name');
      await tab.getByRole('heading', { name: zh ? '没有匹配的审计记录' : 'No matching audit records' }).waitFor();
      assert(!await tab.locator('.execution-pagination, .page-frame-dock').count(), 'Empty audit kept pagination');
      assert(await lockedOwner.locator('option:checked').innerText() === 'Alice' &&
        !await tab.locator('.empty-state :is(button, summary)').count(), 'An empty search lost the verified registration owner');
      await keyword.fill('check_file');
      await summary.filter({ hasText: zh ? '匹配 4 · 本页 4' : 'Matched 4 · Showing 4' }).waitFor();
      assert(await records.count() === 4 && await row('check_file').count() === 4, 'Tool filter crossed the device scope');
      assert(!await tab.evaluate(() => JSON.stringify([location.href, history.state]).includes('check_file')), 'Keyword leaked to history');
      const action = row('check_file').nth(2).locator('.admin-audit-expand-btn');
      await action.scrollIntoViewIfNeeded();
      await action.click();
      await drawer.locator('.audit-identifiers > summary').click();
      await drawer.getByText('job_12', { exact: true }).waitFor();
      assert(!await drawer.locator('pre, textarea, a[href*="/output"]').count(), 'Execution output appeared in audit');
      assert(requests.slice(before).every(p => checkPinned(p) && p.status === 'failed'), 'Tool search or selection dropped an exact condition');
      if (back === 'browser') await tab.goBack();
      else {
        if (back === 'close') await drawer.getByRole('button', { name: zh ? '关闭' : 'Dismiss' }).click();
        else await tab.keyboard.press('Escape');
        await drawer.waitFor({ state: 'hidden' });
        await frame();
        assert(await action.evaluate(el => el === document.activeElement) && await keyword.inputValue() === 'check_file', 'Drawer close lost focus or search');
        await button(zh ? '返回 仪表盘' : 'Back to Dashboard').click();
      }
      await drill.waitFor();
      await frame();
      assert(tab.url() === dashboard && await drill.evaluate(el => document.activeElement === el), 'Return lost the device source or focus at ' + width);
      assert(await last.getAttribute('aria-checked') === 'true' && await tab.locator('.dashboard-bars').getAttribute('data-metric') === 'calls'
        && Math.abs(await pageTop() - originalTop) <= 3, 'Return changed metric, selected hour or scroll at ' + width);
    }
    assert(!failures.length, failures.join(', '));
    return measured;
  } finally {
    await tab.close();
  }
}
