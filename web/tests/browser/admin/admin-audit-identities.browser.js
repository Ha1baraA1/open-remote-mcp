// Serve web/ with Vite and use playwright-cli run-code --filename=tests/browser/admin/admin-audit-identities.browser.js.
async page => {
  const tab = await page.context().newPage();
  const url = new URL('/admin/audit', page.url()).href;
  const assert = (ok, why) => { if (!ok) throw new Error(why); };
  const errors = [];
  const a = 'usr_100000000000000000000000000000000000000000001';
  const b = 'usr_200000000000000000000000000000000000000000002';
  const unknown = 'usr_300000000000000000000000000000000000000000003';
  const users = [
    { userId: b, displayName: '林可', proxyUsername: 'lin-b', username: '' },
    { userId: a, displayName: '林可', proxyUsername: 'lin-a', username: '' },
    { userId: unknown, displayName: '', proxyUsername: '', username: '' },
    { userId: 'usr_login_only', displayName: '', proxyUsername: 'login-only', username: '' },
  ];
  const owner = { ownerUserId: a, ownerDisplayName: '林可' };
  const at = '2026-12-20T12:00:00Z';
  const device = { ...owner, id: 'lin-a-pc', online: true, enabled: true, platform: 'linux', createdAt: at };
  const jobs = [
    { ...owner, mode: 'async', id: 'job_a', deviceId: device.id, toolName: 'read_file', createdAt: at,
      status: 'failed', grantId: 'grant_a', clientId: 'client_a', clientName: 'client_a', approvedBy: b, timeoutSeconds: 20 },
    { ...owner, ownerUserId: b, mode: 'sync', id: 'call_b', requestId: 'request_b', deviceId: 'lin-b-pc',
      toolName: 'list_files', createdAt: at, durationMs: 20, authType: 'oauth', status: 'succeeded',
      grantId: 'grant_b', clientId: 'client_b', clientName: 'Console CLI', outcomeSource: 'executor', outcomeReason: 'completed' },
  ];
  const approvals = [{
    ...owner, id: 'approval_a', mode: 'async', deviceId: device.id, toolName: 'read_file', expiresAt: '2035-01-01T00:00:00Z',
    clientId: 'client_a', clientName: 'client_a', onTimeout: 'deny',
  }];
  const snapshots = {
    devices: [{ ...device, ownerUserId: b, id: 'lin-b-pc' }, device],
    approvals,
    grants: [{ ...owner, id: 'grant_a', clientId: 'client_a', clientName: 'client_a', issuedAt: at, lastUsedAt: at, expiresAt: at }],
    tokens: [{ ...owner, id: 'pat_a', grantId: 'grant_a', name: 'pat_a', createdAt: at }],
  };
  let directoryStatus = 200;
  let scoped = [];
  let blockDevices = false;
  const select = tab.getByRole('combobox', { name: 'Filter by user' });
  const table = tab.locator('.audit-table');
  const current = () => select.evaluate(el => [el.value, el.selectedOptions[0].textContent]);
  const go = async kind => {
    await tab.locator('#admin-audit-tab-' + kind).click();
    await tab.locator('#admin-audit-tab-' + kind + '[aria-selected=true]').waitFor();
    await tab.locator('.audit-loading').waitFor({ state: 'detached' });
  };
  const checkOwner = async (id, expected) => {
    const [selected, label] = await current();
    assert(selected === id && label === expected && new URL(tab.url()).searchParams.get('userId') === id,
      'Lost the selected owner or changed its label: ' + JSON.stringify([selected, label, expected, tab.url()]));
  };
  tab.setDefaultTimeout(6000);
  tab.on('pageerror', error => errors.push(error.message));
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      window.EventSource = class extends EventTarget { close() {} };
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: async text => { window.copied = text; } } });
    });
    await tab.route('**/api/**', route => {
      const { pathname, searchParams } = new URL(route.request().url());
      const reply = json => route.fulfill({ json });
      if (route.request().method() !== 'GET') errors.push('Unexpected write ' + pathname);
      if (pathname === '/api/session') return reply({
        role: 'admin', authScope: 'u'.repeat(43), authMode: 'proxy_header', authMethod: 'proxy_header',
        userId: 'admin', displayName: 'Admin', devices: [], pendingApprovalCount: 0,
      });
      if (pathname === '/api/admin/users') return directoryStatus === 200 ? reply({ users })
        : route.fulfill({ status: directoryStatus, json: { code: 'directory_unavailable' } });
      if (blockDevices && pathname === '/api/admin/audit/devices') {
        return route.fulfill({ status: 403, json: { code: 'forbidden' } });
      }
      if (pathname === '/api/admin/audit/jobs') {
        const id = searchParams.get('userId');
        scoped.push(id);
        const result = jobs.filter(row => row.ownerUserId === id && row.mode === searchParams.get('mode'));
        return reply({ page: 1, total: result.length, jobs: result });
      }
      const kind = pathname.split('/').at(-1);
      if (pathname === '/api/admin/audit/' + kind && Object.hasOwn(snapshots, kind)) return reply({ [kind]: snapshots[kind] });
      errors.push('Unexpected read ' + pathname);
      return route.fulfill({ status: 404 });
    });
    await tab.setViewportSize({ width: 1366, height: 830 });
    await tab.emulateMedia({ reducedMotion: 'reduce' });
    for (const status of [200, 503]) {
      directoryStatus = status;
      scoped = [];
      await tab.goto(url);
      await table.getByText('lin-a-pc', { exact: true }).waitFor();
      if (status === 503) await tab.getByText(/Could not load the full user list/).waitFor();
      else await table.getByText('林可 (lin-a)', { exact: true }).waitFor();
      const first = status === 200 ? '林可 (lin-a)' : '林可 (1)';
      const second = status === 200 ? '林可 (lin-b)' : '林可 (2)';
      if (status === 200) {
        const options = await select.locator('option').allTextContents();
        assert(options.includes('login-only') && options.includes('Name unavailable'), 'Missing fallback login or unavailable state');
      }
      await select.selectOption({ label: first });
      await table.getByText('lin-b-pc').waitFor({ state: 'detached' });
      for (const kind of ['devices', 'jobs', 'approvals', 'tokens', 'grants']) {
        await go(kind);
        const action = table.locator('.admin-audit-expand-btn');
        await action.waitFor();
        await checkOwner(a, first);
        await action.click();
        const detail = kind === 'jobs' ? tab.getByRole('dialog') : table.locator('.admin-audit-extra');
        await detail.locator('.audit-identifiers > summary').waitFor();
        const content = await detail.innerText();
        assert(content.includes(first) && ![a, b, 'client_a', 'grant_a', 'pat_a', 'job_a', 'approval_a'].some(id => content.includes(id)),
          'Unreadable or exposed identifiers in ' + kind + ': ' + content);
        if (kind === 'jobs' && status === 200) assert(content.includes(second), 'Approver did not use the same display rules');
        await detail.locator('.audit-identifiers > summary').click();
        const user = detail.locator('dd').filter({ has: tab.getByText(a, { exact: true }) });
        await user.getByRole('button').click();
        assert(await tab.evaluate(() => window.copied) === a, 'Copied a different owner');
        if (kind === 'jobs') {
          await tab.keyboard.press('Escape');
          await detail.waitFor({ state: 'hidden' });
        }
      }
      await select.selectOption({ label: second });
      await go('approvals');
      await tab.getByRole('heading', { name: 'No matching audit records' }).waitFor();
      await checkOwner(b, second);
      await go('jobs');
      await tab.getByRole('heading', { name: 'No matching audit records' }).waitFor();
      await checkOwner(b, second);
      await tab.locator('.audit-options-toggle').click();
      await tab.getByRole('button', { name: 'Sync calls', exact: true }).click();
      await table.getByText('list_files').waitFor();
      await table.locator('.admin-audit-expand-btn').click();
      const drawer = tab.getByRole('dialog');
      await drawer.getByText('Console CLI', { exact: true }).waitFor();
      assert(!(await drawer.innerText()).includes('call_b'), 'Call ID appeared by default');
      await drawer.locator('.audit-identifiers > summary').click();
      for (const id of ['call_b', 'request_b', b, 'grant_b', 'client_b']) await drawer.getByText(id, { exact: true }).waitFor();
      assert(scoped.includes(a) && scoped.includes(b) && scoped.every(id => id === a || id === b), 'Switching users widened scope');
      await tab.keyboard.press('Escape');
      await drawer.waitFor({ state: 'hidden' });
    }
    blockDevices = true;
    await tab.getByRole('button', { name: 'Refresh', exact: true }).click();
    await tab.getByRole('button', { name: 'Retry' }).waitFor();
    assert(!await select.count() && !await table.count() && !(await tab.locator('main').innerText()).includes('林可'),
      'Revoked audit metadata reappeared with stale names');
    assert(!errors.length, errors.join(', '));
    return 'Five-tab identity, duplicate names, 503, real owner scope, technical disclosure, copy and revocation passed';
  } finally {
    await tab.close();
  }
}
