// Serve web/ with Vite and use playwright-cli run-code --filename=tests/browser/admin/admin-audit-navigation.browser.js.
async page => {
  const tab = await page.context().newPage();
  const origin = new URL(page.url()).origin;
  const audit = origin + '/admin/audit';
  const jobsUrl = audit + '?kind=jobs&mode=async&status=failed&device=pc&userId=owner';
  const configUrl = audit + '/devices/pc/config';
  const assert = (ok, why) => { if (!ok) throw new Error(why); };
  const errors = [];
  tab.setDefaultTimeout(6000);
  tab.on('pageerror', error => errors.push(error.message));
  const owner = { ownerUserId: 'owner', ownerDisplayName: 'Alice' };
  const createdAt = '2026-12-20T10:00:00Z';
  const pc = { ...owner, id: 'pc', enabled: true, online: true, platform: 'linux', createdAt };
  const overview = {
    ...owner, deviceId: 'pc', generation: 'gen-a', online: true, platform: 'linux', status: 'applied',
    stateRevision: 1, desiredVersion: 1, appliedVersion: 1, reportedVersion: 1, managedState: 'ok',
    startupConfig: null, startupDiff: [], fallbacks: [], isolatedPaths: [], reported: null, desired: null,
    pendingChanges: [], localRestrictions: null, localRestrictionsSet: true, capabilities: null,
    canRead: false, canEdit: false, canQueue: false, requiresOnline: false,
  };
  const jobs = Array.from({ length: 111 }, (_, i) => ({
    ...owner, mode: 'async', id: 'job_' + i, status: 'failed', deviceId: 'pc', createdAt,
    toolName: 'private_tool_' + i, clientId: 'client', clientName: 'CLI', execMs: i + 1, timeoutSeconds: 30,
  }));
  let config = overview;
  let devices = [pc];
  let delayed;
  let denied = false;
  const reads = [];
  const table = tab.locator('#admin-audit-panel table');
  const source = i => table.locator('tbody tr').filter({ has: tab.getByText('private_tool_' + i, { exact: true }) });
  const link = i => source(i).getByRole('link');
  const search = tab.getByRole('searchbox', { name: 'Search execution metadata' });
  const title = tab.locator('.device-config h1:focus');
  const back = name => tab.locator('header').getByRole('button', { name, exact: true });
  const jobsBack = back('Back to Cross-user audit · Executions');
  const deviceBack = back('Back to Cross-user audit · Devices');
  const scroll = () => table.evaluate(el => el.closest('[data-page-scroll]').scrollTop);
  const fits = async target => {
    for (const size of [16, 20]) {
      const style = await tab.addStyleTag({ content: 'html { font-size: ' + size + 'px !important; }' });
      const metrics = await target.locator('span:visible').evaluate(el => ({
        width: innerWidth, label: el.innerText, x: el.scrollWidth - el.clientWidth, y: el.scrollHeight - el.clientHeight,
        top: el.getBoundingClientRect().top,
        bottom: el.closest('header').getBoundingClientRect().bottom - el.getBoundingClientRect().bottom,
      }));
      assert(metrics.x <= 1 && metrics.y <= 1 && metrics.bottom >= 0 && metrics.top >= 0,
        'Return target clipped at ' + size + 'px ' + JSON.stringify(metrics));
      await style.evaluate(el => el.remove());
    }
  };
  const ready = async () => {
    await title.waitFor();
    await tab.getByRole('tab', { name: /^(Effective|生效配置)$/, selected: true }).waitFor();
    assert(tab.url() === configUrl && await title.count(), 'Read-only config lost its route or heading focus');
    assert(!await tab.getByRole('tab', { name: /^(Edit|编辑)$/ }).count(), 'Read-only config offered editing');
  };
  const privateSearch = async () => assert(await tab.evaluate(() => {
    const data = [location.href, history.state, localStorage, sessionStorage];
    return !JSON.stringify(data).includes('private_tool');
  }), 'A private query escaped into route or storage');
  const menu = async mode => {
    await tab.locator('header .crumb-switch').click();
    const current = tab.locator('.menu-popover [aria-current="' + mode + '"]');
    const previous = tab.url();
    assert(await current.innerText() === 'Cross-user audit' && await current.evaluate(el => !el.closest('a,button')),
      'Selected menu item still navigates to default tab');
    await current.click();
    await tab.keyboard.press('Escape');
    assert(tab.url() === previous && !await tab.locator('.sidebar a[href="/admin/audit"]').count(),
      'The active audit section reset the current route');
  };
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget { close() {} };
    });
    await tab.route('**/api/**', async route => {
      const { pathname, searchParams } = new URL(route.request().url());
      const reply = json => route.fulfill({ json });
      if (route.request().method() !== 'GET') errors.push('Unexpected write to ' + pathname);
      if (pathname === '/api/session') return reply({
        userId: 'admin', role: 'admin', authMode: 'proxy_header', authMethod: 'proxy_header',
        authScope: 'a'.repeat(43), devices: [], pendingApprovalCount: 0,
      });
      if (pathname === '/api/admin/users') return reply({ users: [{ userId: 'owner', displayName: 'Alice', proxyUsername: 'alice' }] });
      if (pathname === '/api/admin/audit/devices') {
        if (delayed) await delayed.promise;
        if (denied) return route.fulfill({ status: 403, json: { code: 'forbidden' } });
        return reply({ devices });
      }
      if (pathname === '/api/admin/audit/devices/pc/config') return reply(config);
      if (pathname === '/api/admin/audit/approvals') return reply({ approvals: jobs.slice(0, 2).map(job => ({
        ...job, onTimeout: 'deny', expiresAt: '2030-12-21T01:02:03Z',
      })) });
      if (pathname === '/api/admin/audit/jobs') {
        const params = Object.fromEntries(searchParams);
        reads.push(params);
        const rows = jobs.filter(row => !params.q || row.toolName.includes(params.q));
        if (params.sort === 'duration_desc') rows.reverse();
        const anchor = rows.findIndex(row => row.id === params.anchor);
        const limit = Number(params.limit);
        const current = anchor === -1 ? Number(params.page) : Math.floor(anchor / limit) + 1;
        return reply({ jobs: rows.slice((current - 1) * limit, current * limit), page: current, total: rows.length });
      }
      errors.push('Unexpected read ' + pathname);
      return route.fulfill({ status: 404 });
    });
    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'light' });
    await tab.goto(jobsUrl);
    await link(0).waitFor();
    await menu('page');
    const changed = tab.waitForRequest(request => new URL(request.url()).searchParams.get('q') === 'private_tool');
    await search.fill('private_tool');
    await changed;
    await tab.locator('.audit-options-toggle').click();
    await tab.getByRole('combobox', { name: 'Sort executions' }).selectOption('duration_desc');
    await link(110).waitFor();
    await tab.getByRole('combobox', { name: 'Page size' }).selectOption('50');
    await link(61).waitFor();
    await tab.getByRole('button', { name: 'Next page' }).click();
    await source(37).getByRole('button').click();
    const drawer = tab.getByRole('dialog', { name: 'Execution details' });
    await drawer.waitFor();
    await tab.keyboard.press('Escape');
    await drawer.waitFor({ state: 'hidden' });
    await link(34).focus();
    const top = await scroll();
    assert(top > 0, 'Missing list scroll precondition');
    await link(34).press('Enter');
    await ready();
    await privateSearch();
    await menu('location');
    for (const method of ['header', 'history']) {
      reads.length = 0;
      delayed = Promise.withResolvers();
      if (method === 'header') await jobsBack.click();
      else await tab.goBack();
      await source(34).waitFor();
      assert(!await table.getByRole('link').count(), 'Restored link before current ownership read');
      delayed.resolve();
      delayed = undefined;
      await source(34).locator('a:focus').waitFor();
      assert(await source(37).getAttribute('data-current') === 'true', 'Focus replaced the selected execution');
      assert(tab.url() === jobsUrl && await search.inputValue() === 'private_tool' && !await drawer.count(),
        'Returning lost route, search, or drawer state');
      assert(reads.length > 0 && reads.every(read => read.mode === 'async' && read.device === 'pc' &&
        read.userId === 'owner' && read.q === 'private_tool' && read.status === 'failed' && read.anchor === 'job_37' &&
        read.page === '2' && read.limit === '50' && read.sort === 'duration_desc'), 'Wrong first read ' + JSON.stringify(reads));
      assert(Math.abs(await scroll() - top) < 3, 'Original scroll position changed');
      await privateSearch();
      await tab.goForward();
      await ready();
    }
    delayed = Promise.withResolvers();
    await jobsBack.click();
    await source(34).waitFor();
    await search.click();
    delayed.resolve();
    delayed = undefined;
    await link(34).waitFor();
    assert(await search.evaluate(el => el === document.activeElement), 'A late directory read stole focus');
    await tab.goForward();
    await ready();
    devices = [];
    const directory = tab.waitForResponse(response => new URL(response.url()).pathname === '/api/admin/audit/devices');
    await jobsBack.click();
    await directory;
    await source(34).getByText('pc', { exact: true }).waitFor();
    assert(!await table.getByRole('link').count(), 'A deleted device kept its link');
    await tab.goForward();
    await ready();
    devices = [{ ...pc, createdAt: '2026-12-26T00:00:00Z' }];
    config = { ...overview, generation: 'gen-b' };
    await jobsBack.click();
    await link(34).waitFor();
    assert(!await table.locator('a:focus').count(), 'A recreated device inherited focus');
    await tab.goForward();
    await tab.getByText(/removed or replaced/).waitFor();
    assert(!await tab.getByRole('tab').count(), 'Forward silently displayed a new registration');
    await jobsBack.click();
    await link(34).click();
    await ready();
    denied = true;
    await jobsBack.click();
    await tab.getByRole('button', { name: 'Retry' }).waitFor();
    assert(!await table.count(), 'Denied directory read revived old audit rows');
    denied = false;
    devices = [pc];
    config = { ...overview, ownerUserId: 'other' };
    await tab.goto(audit);
    await table.getByRole('link').click();
    await tab.getByText(/removed or replaced/).waitFor();
    assert(!await tab.getByRole('tab').count(), 'New owner was displayed as the originating owner');
    config = overview;
    await deviceBack.click();
    await table.getByRole('button').click();
    const detail = table.locator('.admin-audit-extra');
    await detail.getByRole('link').click();
    await ready();
    await deviceBack.click();
    await detail.locator('a:focus').waitFor();
    await detail.getByRole('button', { name: 'View async jobs for this user and device' }).click();
    await link(0).click();
    await ready();
    await jobsBack.click();
    await source(0).locator('a:focus').waitFor();
    await deviceBack.click();
    await detail.locator('button:focus').waitFor();
    await tab.goto(audit + '?kind=approvals');
    await source(1).getByRole('button').click();
    await link(1).click();
    await ready();
    await back('Back to Cross-user audit · Approvals').click();
    await source(1).locator('a:focus').waitFor();
    await detail.locator('.audit-identifiers > summary').click();
    await detail.getByText('job_1', { exact: true }).waitFor();
    await tab.goto(configUrl);
    await ready();
    const defaultList = tab.locator('header').getByRole('link', { name: 'View audited devices' });
    assert(!await deviceBack.count() && !await defaultList.locator('svg').count(), 'A direct visit claimed a previous audit list');
    await tab.setViewportSize({ width: 320, height: 640 });
    await fits(defaultList);
    await defaultList.click();
    await table.getByRole('link').waitFor();
    assert(tab.url() === audit, 'Direct route failed to open Devices');
    await tab.goBack();
    assert(tab.url() !== configUrl, 'Direct entry created a Back loop');
    for (const [width, zh] of [[390, false], [390, true], [320, true], [320, false]]) {
      await tab.setViewportSize({ width, height: 844 });
      await tab.emulateMedia({ colorScheme: zh ? 'dark' : 'light' });
      await tab.goto(jobsUrl);
      if (zh) {
        await back('Switch language').click();
        await tab.getByRole('button', { name: '简体中文' }).click();
      }
      await link(15).click();
      await ready();
      const target = zh ? back('返回 跨用户审计 · 执行记录') : jobsBack;
      await fits(target);
      await target.click();
      await source(15).locator('a:focus').waitFor();
      assert(tab.url() === jobsUrl, 'Phone lost execution filters');
    }
    assert(!errors.length, errors.join(', '));
    return { desktop: 'header, history, menu, direct, nested, owner, generation, denied', phone: ['390-en', '390-zh', '320-zh', '320-en'] };
  } finally {
    if (delayed) delayed.resolve();
    await tab.close();
  }
}
