// Run with playwright-cli run-code --filename=tests/browser/admin/dashboard-navigation.browser.js against the local Console.
async page => {
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  const origin = new URL(page.url()).origin;
  const dashboard = origin + '/admin/dashboard';
  const check = (condition, message) => { if (!condition) throw new Error(message); };
  const failures = [];
  const sizes = [];
  tab.on('pageerror', error => failures.push(error.message));
  const stamp = '2026-12-21T07:00:00.123456789Z';
  const createdAt = '2026-12-01T00:00:00Z';
  let offset = 0;
  let shortList;
  const tool = i => ({
    name: i === 2 ? 'run_command' : i === 5 ? 'session_start' : 'tool_' + String(i).padStart(2, '0'), hub: i > 14,
    calls: 100 + i, ok: 100 + i - (i === 8 ? 39 : i), nonzeroExit: 0, truncated: i,
    platformFailure: i === 8 ? 39 : i, executorCancelled: 0, executorTimeout: 0, unclassified: 0, other: 0,
    ...i !== 1 && { p95Ms: i === 4 ? 0 : i === 3 ? 5000 : i * 10 },
  });
  const viewport = tab.locator('main [data-page-scroll]');
  const sort = tab.locator('.dashboard-tool-actions select:visible');
  const preview = tab.locator('.dashboard-tools-table:visible tbody code, .dashboard-tools-compact:visible summary code');
  const all = tab.locator('.dashboard-view-all');
  const modal = tab.getByRole('dialog');
  const drill = tab.locator('.dashboard-drilldown[href*="status=failed"]');
  const bars = tab.locator('.dashboard-bars [role="radio"]');
  const active = tab.locator('.dashboard-bars [aria-checked="true"]');
  const button = name => tab.getByRole('button', { name, exact: true });
  const frames = () => tab.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  const scrollTop = () => viewport.evaluate(el => el.scrollTop);
  const focused = target => target.evaluate(el => document.activeElement === el);
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'zh-CN');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget { close() {} };
    });
    await tab.route('**/api/**', route => {
      const { pathname, searchParams } = new URL(route.request().url());
      const json = value => route.fulfill({ json: value });
      if (route.request().method() !== 'GET') failures.push('Unexpected write ' + pathname);
      if (pathname === '/api/session') return json({
        authScope: 'd'.repeat(43), role: 'admin', userId: 'admin', authMode: 'proxy_header', authMethod: 'proxy_header',
        devices: [], pendingApprovalCount: 0,
      });
      if (pathname === '/api/admin/users') return json({ users: [] });
      if (pathname === '/api/admin/audit/devices') return json({ devices: [] });
      if (pathname === '/api/admin/audit/jobs') {
        const { finishedFrom, finishedTo, mode, status } = Object.fromEntries(searchParams);
        check(mode === 'async' && status === 'failed' && finishedFrom && finishedTo, 'Audit missing exact filters');
        return json({ finishedFrom, finishedTo, total: 1, page: 1, jobs: [{
          mode, status, ownerUserId: 'owner', ownerDisplayName: 'Owner', id: 'job_1',
          toolName: 'window_failure', clientName: 'Sample', clientId: 'c', grantId: 'g', deviceId: 'pc',
          timeoutSeconds: 30, createdAt, finishedAt: finishedTo,
        }] });
      }
      if (pathname !== '/api/admin/dashboard') {
        failures.push('Unexpected route ' + pathname);
        return route.fulfill({ status: 404 });
      }
      const range = searchParams.get('window');
      const mode = searchParams.get('mode');
      const includeHub = searchParams.get('includeHub') === 'true';
      check(mode !== 'async' || !includeHub, 'Hub tools in async query');
      const count = shortList ?? (range === 'startup' ? 7 : includeHub ? 21 : 14);
      const tools = Array.from({ length: count }, (_, i) => tool(i + 1));
      const sum = key => tools.reduce((n, item) => n + item[key], 0);
      const exceptionCalls = sum('platformFailure');
      const totals = { calls: sum('calls'), ok: sum('ok'), exceptionCalls, nonzeroExit: 0, truncated: sum('truncated'), p95Ms: 125 };
      const length = range === '7d' ? 7 : 24;
      const stride = range === '7d' ? 86400000 : 3600000;
      const time = i => new Date(Date.parse(stamp) + offset + i * stride).toISOString().replace('Z', '456789Z');
      const buckets = Array.from({ length }, (_, i) => ({
        from: time(i), to: time(i + 1),
        calls: count ? i === 2 ? totals.calls - length + 1 : 1 : null,
        exceptionCalls: count ? i === 2 ? exceptionCalls : 0 : null,
      }));
      return json({
        sampledAt: time(length), processStartedAt: createdAt, version: 'v1.0', paused: false,
        totalDevices: 7, onlineDevices: 7, offlineDevices: 0, disabledDevices: 0, maxMemoryRatio: 0.45,
        activeJobs: 0, activeCalls: 0, pendingSync: 0, pendingAsync: 0, pendingResults: 0, orphanedJobs: 0,
        totals, exceptionCalls, tools,
        jobs: mode === 'async' ? [{ status: 'failed', completions: 1, p95Ms: 5 }] : [],
        ...range !== 'startup' && { history: { finishedFrom: time(0), finishedTo: time(length), buckets } },
      });
    });

    for (const [width, height, lang] of [[1440, 900], [1366, 768, 'en'], [1280, 720], [390, 844], [320, 640], [320, 640, 'en'], [844, 390]]) {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ colorScheme: width === 320 || width === 1366 ? 'dark' : 'light', reducedMotion: 'reduce' });
      await tab.goto(dashboard + '?window=7d&mode=all');
      await all.waitFor();
      if (lang === 'en') {
        await button('切换界面语言').click();
        await button('English').click();
        await tab.locator('html[lang="en"]').waitFor();
      }
      const before = await viewport.evaluate(el => el.scrollHeight);
      check(await preview.count() === 5 && (await preview.first().innerText()) === 'tool_14', 'Preview missing full sort');
      await tab.locator('.dashboard-total').getByText('1,505').waitFor();
      await tab.locator('.dashboard-filters input').click();
      await preview.first().filter({ hasText: 'tool_21' }).waitFor();
      await tab.locator('.dashboard-total').getByText('2,331').waitFor();
      check(await preview.count() === 5 && (await tab.locator('.dashboard-tools-heading').innerText()).includes('21'), 'Hub scope not counted');
      const geometry = await viewport.evaluate(el => {
        const link = el.querySelector('.dashboard-view-all').getBoundingClientRect();
        const row = el.querySelector('.dashboard-tools-table tbody tr:last-child').getBoundingClientRect();
        return { body: el.scrollHeight, visible: el.clientHeight, bottom: el.getBoundingClientRect().bottom,
          linkY: link.y, linkBottom: link.bottom, rowBottom: row.bottom };
      });
      sizes.push({ width, ...geometry });
      if (width >= 1280) {
        check(geometry.linkBottom <= geometry.bottom, 'View all clipped at ' + width);
        check(geometry.body <= before + 2, 'Tool count pushed content down at ' + width);
        if (width === 1440) check(geometry.rowBottom <= geometry.bottom && geometry.body === geometry.visible,
          'Five tools should fit 1440 × 900 ' + JSON.stringify(geometry));
      }
      await sort.selectOption('exceptionsDesc');
      await preview.first().filter({ hasText: 'tool_08' }).waitFor();
      await sort.selectOption('p95Desc');
      await preview.first().filter({ hasText: 'tool_03' }).waitFor();
      await sort.selectOption('p95Asc');
      await preview.first().filter({ hasText: 'tool_04' }).waitFor();
      await all.scrollIntoViewIfNeeded();
      await all.focus();
      await frames();
      const top = await scrollTop();
      const entry = tab.url();
      await all.press('Enter');
      await modal.waitFor();
      const scope = await modal.locator('.modal-header').innerText();
      check(scope.includes('21') && scope.includes('7') && scope.includes('P95') && scope.includes('Hub'), 'Missing detail scope');
      const rows = modal.locator('.dashboard-tools-table:visible tbody code, .dashboard-tools-compact:visible summary code');
      check(await rows.count() === 10 && await rows.first().innerText() === 'tool_04', 'Detail sort or page size changed');
      if (width === 320) {
        const wrapped = await tab.locator('.dashboard-compact-heading:visible > span, .dashboard-tool-name:visible code')
          .evaluateAll(nodes => nodes.filter(n => n.clientHeight > parseFloat(getComputedStyle(n).lineHeight) + 1)
            .map(n => n.textContent));
        check(wrapped.every(text => text === 'session_start') && wrapped.length <= 1, 'Wrapped tool headings or names ' + wrapped);
      }
      check(!(await modal.evaluate(el => [...el.querySelectorAll('.modal-body, .modal-header, .modal-footer, .dashboard-tool-name, .dashboard-tools-compact')]
        .some(n => n.scrollWidth > n.clientWidth + 1))), 'Horizontal overflow in the tool dialog at ' + width);
      if (width < 1000) {
        await modal.locator('summary').first().click();
        await modal.locator('details[open] dl').waitFor();
      }
      const body = modal.locator('.dashboard-detail-body');
      await body.evaluate(el => el.scrollTop = el.scrollHeight);
      const header = modal.locator('thead:visible, .dashboard-compact-heading:visible');
      check((await header.boundingBox()).y >= (await body.boundingBox()).y - 1, 'Tool headings scrolled away at ' + width);
      const pages = modal.locator('.dashboard-page-controls');
      const next = pages.locator('button').last();
      await next.press('Enter');
      await pages.getByText('2 / 3').waitFor();
      check(await rows.count() === 10 && await body.evaluate(el => el.scrollTop === 0), 'Second page or reading position wrong');
      await next.press('Enter');
      await pages.getByText('3 / 3').waitFor();
      check(await rows.count() === 1 && await rows.first().innerText() === 'tool_01' && await next.isDisabled(),
        'Missing P95 became the fastest tool or the last page is wrong');
      await pages.locator('button').first().click();
      await pages.getByText('2 / 3').waitFor();
      if (width === 320 || width === 1440) await tab.goBack();
      else if (width === 390) await modal.locator('.side-drawer-close').click();
      else await tab.keyboard.press('Escape');
      await modal.waitFor({ state: 'hidden' });
      await frames();
      check(await focused(all) && Math.abs(await scrollTop() - top) < 3 && tab.url() === entry, 'Detail return lost focus, scroll or URL at ' + width);
    }

    for (const count of [0, 3, 5]) {
      shortList = count;
      await tab.goto(dashboard + '?window=7d');
      if (count) await preview.first().waitFor();
      else await tab.locator('.dashboard-empty').waitFor();
      check(await preview.count() === count && !await all.count(), 'Incorrect small result list ' + count);
    }
    shortList = undefined;
    for (const [range, width, shift] of [['24h', 1366, 0], ['7d', 390, 0], ['24h', 320, 3600000], ['7d', 1366, 1]]) {
      offset = 0;
      await tab.setViewportSize({ width, height: width > 1000 ? 768 : 720 });
      const address = dashboard + '?window=' + range + '&mode=async&sort=exceptionsDesc';
      await tab.goto(address);
      await drill.waitFor();
      check(await preview.count() === 5 && await all.isVisible(), 'Async tools pushed out job statuses');
      await button('调用数').click();
      await bars.last().click();
      const selected = await active.getAttribute('aria-label');
      await drill.scrollIntoViewIfNeeded();
      await drill.focus();
      await frames();
      const top = await scrollTop();
      await drill.press('Enter');
      await tab.getByText('window_failure', { exact: true }).first().waitFor();
      offset = shift;
      if (range === '24h') await tab.goBack();
      else await button('返回 仪表盘').click();
      await drill.waitFor();
      await frames();
      check(await focused(drill), 'Focus left status link at ' + width + ' / ' + range);
      check(await button('调用数').getAttribute('aria-pressed') === 'true' && tab.url() === address, 'Lost metric or filters');
      if (shift === 1) {
        check(await tab.locator('.dashboard-shifted').isVisible() && !await active.count(), 'Selected an unrelated time after a rolling update');
      } else {
        check(await active.getAttribute('aria-label') === selected, 'Wrong absolute interval after returning');
        check(Math.abs(await scrollTop() - top) < 3, 'Lost audit reading position');
      }
    }
    check(!failures.length, failures.join('\n'));
    return { sizes, passed: 'Tool overview, complete ranking, detail navigation and absolute time selection' };
  } finally {
    await tab.close();
  }
}
