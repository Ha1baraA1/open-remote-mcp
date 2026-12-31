// Run with playwright-cli run-code --filename=tests/browser/admin/dashboard-fleet.browser.js against the local Console.
async page => {
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  const target = new URL('/admin/dashboard', page.url()).href;
  const errors = [];
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const users = [
    { userId: 'usr_' + 'c'.repeat(32), displayName: 'Alex', username: 'office-east', proxyUsername: 'alice' },
    { userId: 'usr_' + 'd'.repeat(32), displayName: 'Alex', username: 'office-west', proxyUsername: 'bob' },
  ];
  const devices = Array.from({ length: 13 }, (_, i) => ({
    deviceId: i === 12 ? 'workstation' : 'node-' + String(i).padStart(2, '0'),
    ownerUserId: users[i < 10 ? 0 : 1].userId, ownerDisplayName: 'Alex',
    status: i === 8 ? 'disabled' : [2, 5, 12].includes(i) ? 'offline' : 'online',
    generation: 'g' + i,
  }));
  Object.assign(devices[9], {
    deviceId: 'long-device-from-accounting-east', ownerUserId: 'qa', ownerDisplayName: 'QualityAssuranceFromTheEastDistrict',
  });
  const count = status => tab.locator('.dashboard-stat button[data-fleet="' + status + '"]');
  const dialog = tab.locator('dialog:has(.dashboard-fleet)');
  const rows = dialog.locator('.dashboard-fleet-row');
  const search = dialog.getByRole('searchbox');
  const selection = tab.locator('.dashboard-device-scope');
  const focused = locator => locator.evaluate(el => document.activeElement === el);
  const frames = () => tab.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))));
  const queries = [];
  let denied = false;
  tab.on('pageerror', error => errors.push(error.message));
  await tab.addInitScript(() => {
    localStorage.setItem('remote-mcp.locale', 'zh-CN');
    localStorage.setItem('remote-mcp.theme', 'system');
    window.EventSource = class extends EventTarget { close() {} };
  });
  await tab.route('**/api/**', route => {
    const { pathname, searchParams: params } = new URL(route.request().url());
    const json = value => route.fulfill({ json: value });
    if (route.request().method() !== 'GET') errors.push('Unexpected write ' + pathname);
    if (pathname === '/api/session') return json({
      authScope: 'b'.repeat(43), role: 'admin', userId: users[0].userId, authMode: 'proxy_header', authMethod: 'proxy_header',
      devices: [{ id: 'node-02', online: false }, { id: 'node-05', online: false }], pendingApprovalCount: 0,
    });
    if (pathname === '/api/admin/users') return json({ users });
    if (pathname !== '/api/admin/dashboard') {
      errors.push('Unexpected request ' + pathname);
      return route.fulfill({ status: 404 });
    }
    const scoped = params.has('device');
    queries.push(params);
    const requested = params.get('devices') === 'true';
    if (requested && denied) return route.fulfill({ status: 403, json: { code: 'forbidden' } });
    const row = devices.find(device => device.deviceId === params.get('device'));
    if (row && row.generation === 'new-registration' && params.get('generation') === 'g0') {
      return route.fulfill({ status: 409, contentType: 'application/problem+json', json: { code: 'device_changed' } });
    }
    if (scoped && !(requested && params.get('window') === '24h' && params.get('mode') === 'all' && row &&
      params.get('generation') === row.generation && params.get('userId') === row.ownerUserId && !params.has('includeHub'))) {
      errors.push('Wrong scope ' + params);
    }
    const time = i => new Date(Date.UTC(2026, 11, 22, i)).toISOString();
    const buckets = Array.from({ length: 24 }, (_, i) => ({ from: time(i), to: time(i + 1), calls: null, exceptionCalls: null }));
    return json({
      sampledAt: time(24), processStartedAt: time(0), version: 'dev', paused: false,
      totalDevices: devices.length, onlineDevices: devices.filter(row => row.status === 'online').length,
      offlineDevices: devices.filter(row => row.status === 'offline').length,
      disabledDevices: devices.filter(row => row.status === 'disabled').length, maxMemoryRatio: 0,
      activeJobs: 0, activeCalls: 0, pendingSync: 0, pendingAsync: 0, pendingResults: 0, orphanedJobs: 0,
      exceptionCalls: 0, tools: [], jobs: [], totals: { calls: 0, ok: 0, nonzeroExit: 0, exceptionCalls: 0, truncated: 0 },
      deviceStatsAvailable: true, retentionDays: 7,
      ...requested && { deviceStats: { devices, hubCalls: 0, unattributedCalls: 0, ...scoped && { selected: row } } },
      ...scoped && { history: { finishedFrom: time(0), finishedTo: time(24), buckets } },
    });
  });
  try {
    for (const [width, height] of [[1440, 900], [390, 844], [320, 640], [640, 320]]) {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ colorScheme: width === 320 || width === 1440 ? 'dark' : 'light', reducedMotion: 'reduce' });
      await tab.goto(target);
      await count('all').waitFor();
      if (width === 320) {
        await tab.getByRole('button', { name: '切换界面语言' }).click();
        await tab.getByRole('button', { name: 'English' }).click();
        await tab.locator('html[lang="en"]').waitFor();
      }
      const back = width === 320 ? {
        all: 'Back to device list', online: 'Back to online devices', offline: 'Back to offline devices', disabled: 'Back to disabled devices',
      } : { all: '返回设备清单', online: '返回在线设备清单', offline: '返回离线设备清单', disabled: '返回禁用设备清单' };
      check((await tab.locator('.dashboard-current a[href*="status=offline"]').innerText()).includes('2'), 'Personal count');
      for (const status of ['online', 'disabled', 'offline', 'all']) {
        const trigger = count(status);
        await trigger.click();
        await rows.first().waitFor();
        await rows.first().getByText('Alex (alice)').waitFor();
        check(!/usr_|office-/.test(await dialog.innerText()) && !await rows.locator('[aria-label*="usr_"]').count(),
          'An internal owner ID or inactive login reached the device list');
        const expected = devices.filter(row => status === 'all' || row.status === status);
        check(await trigger.innerText() === String(expected.length), 'Only the summary number should be actionable');
        check(await dialog.getByText(/24 小时|24-hour/).isVisible(), 'Missing startup transition hint at ' + width);
        const actual = await rows.locator('code').allTextContents();
        check(actual.join() === expected.slice(0, 10).map(row => row.deviceId).join(), 'Wrong roster ' + status);
        check(await dialog.evaluate(el => [el, el.querySelector('.modal-body')].every(node => node.scrollWidth <= node.clientWidth + 1)
          && el.querySelector('.modal-body').clientHeight >= el.querySelector('li').offsetHeight), 'Unreadable roster at ' + width);
        const roster = tab.url();
        const before = queries.length;
        await rows.first().locator('.badge').click();
        await rows.first().locator('.hint bdi').click();
        await frames();
        check(tab.url() === roster && await dialog.isVisible() && !await selection.count() && before === queries.length,
          'A read-only status or owner opened statistics for ' + status);
        if (status === 'offline') {
          check((await rows.last().innerText()).includes('Alex (bob)'), 'Missing owner of the third offline device');
          await search.fill('not-registered');
          await dialog.locator('[data-empty-kind=search]').waitFor();
          await search.press('Escape');
          check(await focused(search) && await dialog.locator('select').inputValue() === 'offline' && await rows.count() === 3,
            'Clearing an unmatched device search lost status or focus');
          await search.fill('BOB');
          check(await rows.count() === 1, 'Case-insensitive owner search');
          await search.press('Escape');
          check(await rows.count() === 3, 'Search escape dismissed the dialog or widened the status');
          await search.fill('BoB');
          await rows.getByText('workstation').waitFor();
        }
        if (status === 'all') {
          await dialog.locator('.dashboard-page-controls button').last().click();
          await rows.filter({ hasText: 'workstation' }).waitFor();
          check(await rows.count() === 3, 'Last page');
          await search.fill('WoRk');
          check(await rows.count() === 1, 'Partial, case-insensitive device search');
        }
        // The entry label must reflect the filter at selection, even when the opening counter was different.
        const filter = dialog.locator('select');
        if (status === 'disabled' && width === 390) await filter.selectOption('online');
        const active = await filter.inputValue();
        const name = rows.first().getByRole('button');
        const id = await name.innerText();
        const query = await search.inputValue();
        if (status === 'online') await name.locator('code').click();
        else await name.press('Enter');
        await selection.locator('code').waitFor();
        const exit = selection.getByRole('button', { name: back[active], exact: true });
        check(await exit.isVisible() && await focused(selection) && await selection.locator('code').innerText() === id &&
          queries.at(-1).get('device') === id && queries.at(-1).get('window') === '24h', 'Wrong return path or time window for ' + active);
        check(!/WoRk|BoB/.test(tab.url()) && !await tab.evaluate(() => /WoRk|BoB/.test(JSON.stringify(history.state))), 'Search leaked');
        if (status === 'offline') {
          await selection.getByText('Alex (bob)').waitFor();
          check(queries.at(-1).get('userId') === users[1].userId, 'Login search selected the wrong owner');
        }
        if (status === 'online' && width === 390) {
          const position = () => selection.evaluate(el => el.closest('[data-page-scroll]').scrollTop);
          const top = await position();
          await trigger.click();
          await name.click();
          await dialog.waitFor({ state: 'hidden' });
          await frames();
          check(await focused(selection) && Math.abs(await position() - top) <= 1, 'Reselecting the same device lost the heading');
          await exit.click();
          await name.waitFor();
          await frames();
          check(await focused(name), 'Returning after selecting the same device lost the source');
          await tab.keyboard.press('Escape');
          await dialog.waitFor({ state: 'hidden' });
          check(await focused(trigger), 'Dismiss did not return to the original count');
        }
        if (status === 'offline') await tab.goBack();
        else await exit.click();
        await name.waitFor();
        await frames();
        check(tab.url() === roster && await filter.inputValue() === active && await search.inputValue() === query &&
          await focused(name) && await name.innerText() === id && queries.at(-1).get('window') === 'startup',
          'List filter, device focus or original startup window was lost at ' + width);
        if (status === 'online') {
          await tab.goForward();
          await selection.locator('code').waitFor();
          check(await exit.isVisible() && await focused(selection), 'Forward lost the selected device or return destination');
          await tab.goBack();
          await name.waitFor();
          await frames();
          check(await focused(name), 'Back after Forward lost the device-name focus');
        }
        if (query) await search.clear();
        if (status === 'online') await tab.goBack();
        else await tab.keyboard.press('Escape');
        await dialog.waitFor({ state: 'hidden' });
        check(await focused(trigger), 'Lost focus on ' + status + ' at ' + width);
      }
    }
    await count('online').click();
    const old = rows.first().getByRole('button');
    await old.click();
    await selection.locator('code').waitFor();
    devices[0].generation = 'new-registration';
    await tab.goBack();
    await old.waitFor();
    await frames();
    check(!await focused(old), 'Returning focused the same name with a different registration');
    await tab.goForward();
    const changed = tab.getByRole('alert').getByRole('button', { name: '返回在线设备清单' });
    await changed.waitFor();
    check(!await selection.count(), 'Forward displayed the replaced device');
    await changed.click();
    await old.waitFor();
    await frames();
    check(!await focused(old), 'The error return focused the replacement');
    await tab.keyboard.press('Escape');
    await dialog.waitFor({ state: 'hidden' });
    denied = true;
    const denial = tab.waitForResponse(res => res.status() === 403);
    await count('all').click();
    await denial;
    await count('all').waitFor({ state: 'hidden' });
    check(await rows.count() === 0 && !(await tab.locator('main').innerText()).includes('workstation'), 'Revoked roster visible');
    denied = false;
    devices.length = 0;
    await tab.goto(target + '?fleet=all');
    await dialog.locator('[data-empty-kind=devices]').waitFor();
    check(!await rows.count() && !await dialog.locator('[data-empty-kind=search]').count(), 'An unregistered fleet appeared filtered');
    check(!errors.length, errors.join('\n'));
    return 'Fleet filters, owner identity, search, pagination, device scope, return and revocation passed';
  } finally {
    await tab.close();
  }
}
