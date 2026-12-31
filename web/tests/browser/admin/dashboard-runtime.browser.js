// Run against local Vite with playwright-cli run-code --filename=tests/browser/admin/dashboard-runtime.browser.js.
async page => {
  const target = new URL('/admin/dashboard', page.url()).href;
  const users = [
    { userId: 'me', displayName: 'Alice', username: 'alice', proxyUsername: 'alice' },
    { userId: 'other', displayName: 'Bob', username: 'bob', proxyUsername: 'bob' },
  ];
  const devices = ['online', 'offline', 'offline', 'disabled', 'online', 'online'].map((status, i) => ({
    deviceId: 'pc-' + i, generation: 'generation_' + i, status,
    ownerUserId: users[i % 2].userId, ownerDisplayName: users[i % 2].displayName,
  }));
  const quiet = {
    pendingSync: 0, pendingAsync: 0, activeCalls: 0, activeJobs: 0, orphanedJobs: 0, pendingResults: 0,
  };
  const counts = { totalDevices: 6, onlineDevices: 3, offlineDevices: 2, disabledDevices: 1 };
  const mine = devices.filter(row => row.ownerUserId === 'me').map(row => ({
    id: row.deviceId, generation: row.generation, online: row.status === 'online', platform: 'linux', enabled: true,
    mcpVisible: true, offlineSince: null, canRead: true, canEdit: true, configStatus: 'applied',
    workspace: '/fixture', shell: '/bin/sh', redactionMode: 'off',
  }));
  const owner = { ownerUserId: 'other', ownerDisplayName: 'Bob', deviceId: 'pc-1', clientId: 'client', clientName: 'CLI' };
  const pendingRequests = Array.from({ length: 5 }, (_, i) => ({
    ...owner, id: 'request_' + i, mode: i < 2 ? 'sync' : 'async', toolName: 'read_file',
    onTimeout: 'deny', expiresAt: new Date(Date.now() + 3600000).toISOString(),
  }));
  const orphaned = Array.from({ length: 2 }, (_, i) => ({
    ...owner, id: 'job_' + i, mode: 'async', status: 'orphaned', toolName: 'read_file',
    grantId: 'grant', timeoutSeconds: 30, createdAt: new Date().toISOString(),
  }));
  const examples = {
    legacy: { ...quiet, onlineDevices: 7 },
    zero: { ...quiet, totalDevices: 0, onlineDevices: 0, offlineDevices: 0, disabledDevices: 0, deviceStatsAvailable: true },
    summary: { ...quiet, ...counts, pendingSync: 1, activeJobs: 2 },
    large: {
      totalDevices: 1234567, onlineDevices: 1200000, offlineDevices: 34560, disabledDevices: 7,
      pendingSync: 34567, pendingAsync: 1111111, activeCalls: 765432, activeJobs: 654321,
      orphanedJobs: 12345, pendingResults: 1234567, deviceStatsAvailable: true,
    },
    live: {
      ...counts, deviceStatsAvailable: true, pendingSync: 2, pendingAsync: 3, activeCalls: 1, activeJobs: 7,
      orphanedJobs: 2, pendingResults: 4,
    },
  };
  const results = [];
  for (const [locale, width, height, colorScheme] of [['zh-CN', 1366, 768, 'light'], ['en', 320, 640, 'dark']]) {
    const zh = locale === 'zh-CN';
    const format = new Intl.NumberFormat(locale).format;
    const tab = await page.context().newPage();
    const errors = [];
    let sample;
    let gate;
    tab.setDefaultTimeout(6000);
    tab.on('pageerror', error => errors.push(error.message));
    try {
      await tab.addInitScript(locale => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', 'system');
        window.EventSource = class extends EventTarget { close() {} };
      }, locale);
      await tab.route('**/api/**', async route => {
        const request = route.request();
        const { pathname, searchParams } = new URL(request.url());
        const json = value => route.fulfill({ json: value });
        if (request.method() !== 'GET') errors.push(request.method() + ' ' + pathname);
        if (pathname === '/api/session') return json({
          role: 'admin', authMode: 'proxy_header', authMethod: 'proxy_header', userId: 'me', displayName: 'Alice',
          authScope: 'a'.repeat(43), pendingApprovalCount: 0, devices: sample === examples.live ? mine : [],
        });
        if (pathname === '/api/devices') return json({ devices: mine, updatesConfigured: false });
        if (pathname === '/api/admin/users') return json({ users });
        if (pathname === '/api/admin/audit/devices') return json({ devices: [] });
        if (pathname === '/api/admin/audit/approvals') return json({ approvals: pendingRequests });
        if (pathname === '/api/admin/audit/jobs') {
          if (searchParams.get('status') !== 'orphaned' || searchParams.get('mode') !== 'async' || searchParams.has('userId')) {
            errors.push('Wrong reconnect scope ' + request.url());
          }
          return json({ jobs: orphaned, total: orphaned.length, page: 1 });
        }
        if (pathname !== '/api/admin/dashboard') {
          errors.push('Unexpected route ' + request.url());
          return route.fulfill({ status: 404 });
        }
        const roster = searchParams.get('devices') === 'true';
        if (roster && sample !== examples.live) errors.push('Unexpected roster ' + request.url());
        if (gate) await gate.promise;
        const range = searchParams.get('window');
        const size = range === '7d' ? 7 : 24;
        const now = Date.now();
        const stamp = i => new Date(now - (size - i) * (size === 7 ? 86400000 : 3600000)).toISOString();
        const buckets = Array.from({ length: size }, (_, i) => ({ from: stamp(i), to: stamp(i + 1), calls: null, exceptionCalls: null }));
        return json({
          sampledAt: buckets.at(-1).to, processStartedAt: '2026-12-20T00:00:00Z',
          version: 'dev', maxMemoryRatio: 0.1, paused: false, jobs: [], tools: [], exceptionCalls: 0, ...sample,
          ...range !== 'startup' && { history: { finishedFrom: buckets[0].from, finishedTo: buckets.at(-1).to, buckets } },
          ...roster && { deviceStats: { devices, hubCalls: 0, unattributedCalls: 0 } },
        });
      });
      const current = tab.locator('.dashboard-current[aria-busy=false]');
      const stats = current.locator('.dashboard-stat');
      const approvals = current.locator('a[href="/admin/audit?kind=approvals"]');
      const reconnect = current.locator('a[href="/admin/audit?kind=jobs&mode=async&status=orphaned"]');
      const legacyHint = zh ? '当前 Hub 仅提供在线数' : 'This Hub only reports online devices';
      const fleet = status => current.locator('button[data-fleet="' + status + '"]');
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      for (const [name, data] of Object.entries(examples)) {
        sample = data;
        await tab.goto(target);
        await current.waitFor();
        const legacy = name === 'legacy';
        const split = (a, b) => zh ? '同步 ' + format(a) + ' · 异步 ' + format(b) : 'Sync ' + format(a) + ' · Async ' + format(b);
        const totals = [legacy ? data.onlineDevices : data.totalDevices, data.pendingSync + data.pendingAsync,
          data.activeCalls + data.activeJobs, data.pendingResults].map(format);
        const label = [locale, name, width].join(' ');
        const check = (ok, reason) => { if (!ok) throw new Error(label + ' · ' + reason); };
        const metrics = await stats.evaluateAll(rows => rows.map(row => ({
          name: row.querySelector('dt').innerText.trim(),
          value: row.querySelector('dd').innerText.trim(),
          content: row.innerText.replace(/\s+/g, ' '),
        })));
        const [device, pending, active, resultsDue] = metrics;
        check(metrics.length === totals.length && metrics.every((metric, i) => metric.value === totals[i]),
          'Wrong current totals ' + JSON.stringify(metrics));
        check(device.name === (legacy ? (zh ? '在线设备' : 'Online devices') : (zh ? '设备总数' : 'All devices')),
          'Inferred a total from online devices');
        if (legacy) {
          check(!device.content.includes(legacyHint) && !await stats.first().locator('a, button').count(),
            'Legacy Hub leaked explanatory text or an unsupported device link');
        } else {
          const parts = zh ? ['在线', '离线', '禁用'] : ['Online', 'Offline', 'Disabled'];
          for (const [i, status] of ['online', 'offline', 'disabled'].entries()) {
            const count = format(data[status + 'Devices']);
            check(device.content.includes(parts[i] + ' ' + count), 'Missing device scope ' + status);
          }
        }
        check(await stats.first().locator('button[data-fleet]').count() === (data.deviceStatsAvailable ? 4 : 0),
          'Wrong device roster capability');
        for (const [row, sync, async] of [[pending, data.pendingSync, data.pendingAsync], [active, data.activeCalls, data.activeJobs]]) {
          check(row.content.includes(split(sync, async)) === Boolean(sync || async), 'Incorrect split ' + row.content);
        }
        check(await reconnect.count() === Number(data.orphanedJobs > 0) &&
          (!data.orphanedJobs || active.content.includes((zh ? '待重连 ' : 'Awaiting reconnect (') + format(data.orphanedJobs))),
          'Wrong reconnect warning');
        check(await current.locator('.dashboard-stat[data-alert]').count() === Number(data.pendingResults > 0) &&
          await current.locator('a[href="/devices"]').count() === Number(data.pendingResults > 0),
          'Wrong pending result alert ' + resultsDue.content);
        if (legacy) {
          await tab.locator('.page-heading .help-icon-btn').press('Enter');
          const tip = tab.locator('.page-heading [role=tooltip]');
          await tip.filter({ hasText: legacyHint }).waitFor();
          await tab.keyboard.press('Escape');
          await tip.waitFor({ state: 'hidden' });
        }
        results.push(label);
        if (name !== 'live' && name !== 'large') continue;
        const overflow = await current.evaluate(async root => {
          await document.fonts.ready;
          const nodes = [document.documentElement, root, ...root.querySelectorAll('dt, dd, button, a')];
          return nodes.filter(el => el.scrollWidth > el.clientWidth + 1).map(el => el.localName);
        });
        check(!overflow.length, 'Overflow in ' + overflow);
        if (name !== 'live') continue;

        const personal = current.locator('a[href="/devices?status=offline"]');
        check((await personal.innerText()).includes(zh ? '我的离线设备 1 台' : 'My offline devices (1)'),
          'Personal offline count used the instance roster');
        const dialog = tab.locator('dialog:has(.dashboard-fleet)');
        for (const status of ['all', 'online', 'offline', 'disabled']) {
          const button = fleet(status);
          check(await button.evaluate(el => el.tabIndex >= 0 && el.title && el.getAttribute('aria-haspopup') === 'dialog'),
            'Fleet count lacks a keyboard or pointer hint');
          if (status === 'all' || status === 'offline') await button.press(status === 'all' ? 'Enter' : 'Space');
          else await button.click();
          await dialog.locator('.dashboard-fleet-row').first().waitFor();
          const shown = await dialog.locator('.dashboard-fleet-row code').allTextContents();
          const expected = devices.filter(row => status === 'all' || row.status === status);
          check(shown.join() === expected.map(row => row.deviceId).join(), 'Wrong fleet opened from ' + status);
          await tab.keyboard.press('Escape');
          await dialog.waitFor({ state: 'hidden' });
          await tab.waitForFunction(status => document.activeElement.dataset.fleet === status, status);
        }
        const before = await current.innerText();
        const filters = tab.locator('.dashboard-filters');
        for (const [index, key, value] of [[0, 'window', '7d'], [1, 'mode', 'async']]) {
          gate = Promise.withResolvers();
          const read = tab.waitForRequest(req => {
            const url = new URL(req.url());
            return url.pathname === '/api/admin/dashboard' && url.searchParams.get(key) === value;
          });
          if (await filters.locator('select').nth(index).isVisible()) await filters.locator('select').nth(index).selectOption(value);
          else await filters.locator('.view-toggle').nth(index).locator('button').last().click();
          await read;
          await tab.locator('.dashboard-overview[aria-busy=true]').waitFor();
          check(await current.innerText() === before, 'Window or mode change cleared the current instance values');
          gate.resolve();
          gate = null;
          await tab.locator('.dashboard-overview[aria-busy=false]').waitFor();
          check(await current.innerText() === before, 'Window or mode change replaced current instance values');
        }
        const filtered = tab.url();
        await reconnect.click();
        await tab.locator('.audit-jobs .admin-call-row').nth(1).waitFor();
        check(new URL(tab.url()).search === '?kind=jobs&mode=async&status=orphaned', 'Reconnect link changed scope');
        await tab.goBack();
        await current.waitFor();
        check(tab.url() === filtered && await current.innerText() === before, 'Back lost the filtered dashboard');
        check((await approvals.getAttribute('aria-label')).includes(zh ? '全实例' : 'all users'), 'Approval scope omitted');
        if (width === 1366) await approvals.press('Enter');
        else await approvals.click();
        await tab.locator('#admin-audit-tab-approvals[aria-selected=true]').waitFor();
        await tab.locator('.audit-approvals .audit-resource-row').nth(4).waitFor();
        check(new URL(tab.url()).search === '?kind=approvals', 'Dashboard filters leaked into the pending approval audit');
        check(errors.length === 0, errors.join('\n'));
      }
      const address = target + '?window=24h&mode=async';
      const back = tab.getByRole('button', { name: zh ? '返回 仪表盘' : 'Back to Dashboard', exact: true });
      await tab.setViewportSize({ width: 1366, height: 768 });
      sample = examples.live;
      await tab.goto(address);
      for (const path of [
        '/admin/audit?kind=approvals', '/admin/audit?kind=jobs&mode=async&status=orphaned',
        '/devices?status=offline', '/devices',
      ]) {
        const link = current.locator('a[href="' + path + '"]');
        for (const via of path === '/devices' ? ['Top bar', 'Back', 'Removed'] : ['Top bar', 'Back']) {
          await link.waitFor();
          await tab.locator('.page-heading-actions button').last().focus();
          for (let i = 0; i < 12 && !await link.evaluate(el => el === document.activeElement); i++) {
            await tab.keyboard.press('Tab');
          }
          if (!await link.evaluate(el => el === document.activeElement)) throw new Error('Unreachable by Tab: ' + path);
          await tab.keyboard.press('Enter');
          await tab.waitForURL(new URL(path, target).href);
          await back.waitFor();
          if (path.startsWith('/devices')) await tab.locator('[data-device-card]').first().waitFor();
          else await tab.locator('.audit-table .admin-audit-expand-btn').first().waitFor();
          const removed = via === 'Removed';
          if (removed) sample = { ...examples.live, pendingResults: 0 };
          if (via === 'Top bar') await back.click();
          else await tab.goBack();
          await tab.waitForURL(address);
          await current.waitFor();
          const focused = await (removed ? current : link).evaluate(async el => {
            await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
            return document.activeElement === el;
          });
          if (!focused || (removed && await link.count())) throw new Error(
            [locale, via, path, removed ? 'missing link fallback' : 'return focus'].join(' · '));
        }
      }
      if (errors.length) throw new Error(errors.join('\n'));
    } finally {
      if (gate) gate.resolve();
      await tab.close();
    }
  }
  return results;
}
