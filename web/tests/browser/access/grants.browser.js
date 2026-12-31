// Serve web/ with Vite and use playwright-cli run-code --filename=tests/browser/access/grants.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const authScope = 'a'.repeat(43);
  const summary = { authScope, devices: [], pendingApprovalCount: 0, sudoUntil: null };
  const session = { ...summary, userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user', authMode: 'proxy_header', authMethod: 'proxy_header' };
  const redirectUri = 'https://client.example.test/callback';
  const oldest = {
    id: 'grant-oldest', ownerUserId: 'owner-oldest', ownerDisplayName: 'Oldest Owner', email: 'oldest@example.test',
    issuedAt: '2025-01-01T00:00:00Z', lastUsedAt: '2026-03-01T00:00:00Z',
    expiresAt: '2027-01-01T00:00:00Z', absoluteExpiresAt: '2028-01-01T00:00:00Z', refreshable: false,
    scopeRevision: 'srev_oldest_1',
    deviceScope: { mode: 'all', devices: {} },
    client: { id: 'client-oldest', name: 'Oldest client', static: true, authMethod: 'none', redirectUris: [], grantTypes: ['authorization_code'] },
  };
  const middle = {
    ...oldest, id: 'grant-middle', ownerUserId: 'owner-middle', ownerDisplayName: 'Middle Owner', email: 'middle@example.test',
    lastUsedAt: '2026-03-01T00:00:00.123456789Z', refreshable: true,
    scopeRevision: 'srev_middle_1',
    deviceScope: { mode: 'selected', devices: { pc: { visibility: 'inherit' } } },
    client: { ...oldest.client, id: 'client-middle', name: 'Middle client' },
  };
  const newest = {
    ...oldest, id: 'grant-active+selected', ownerUserId: 'owner-active', ownerDisplayName: 'Active Owner', email: 'active@example.test',
    lastUsedAt: '2026-03-01T00:00:00.9Z', refreshable: true,
    scopeRevision: 'srev_newest_1',
    client: { id: 'client-active-id', name: 'Active client', static: false, authMethod: 'client_secret_basic',
      redirectUris: [redirectUri, 'https://client.example.test/second-callback'], grantTypes: ['authorization_code', 'refresh_token'] },
  };
  let grants = [oldest, newest, middle];
  let readStatus = 200;
  const devices = Array.from({ length: 32 }, (_, index) => ({
    id: index === 0 ? 'pc' : `pc-${index}`, description: 'Workstation', enabled: true, mcpVisible: true,
  }));
  const writes = [];
  const errors = [];
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  tab.on('pageerror', error => errors.push(error.message));

  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  const equal = (actual, expected, label) => assert(actual === expected,
    `${label}: expected ${JSON.stringify(expected)}, received ${JSON.stringify(actual)}`);
  const inventory = () => tab.locator('#grant-inventory');
  const cards = () => inventory().locator('[data-grant-card]');
  const card = name => cards().filter({ has: tab.getByRole('button', { name, exact: true }) });
  const drawer = name => tab.getByRole('dialog', { name, exact: true });
  const confirmation = () => tab.getByRole('alertdialog', { name: 'Revoke this grant?', exact: true });
  const field = (dialog, label) => dialog.locator('dt').filter({ hasText: new RegExp(`^${label}$`) }).locator('xpath=following-sibling::dd[1]');
  const emitGrants = () => tab.evaluate(() => window.deliverFixtureEvent('grants', {}));
  const expectOrder = async names => {
    await cards().first().waitFor();
    const actual = await cards().allTextContents();
    equal(actual.length, names.length, 'Grant count');
    names.forEach((name, index) => assert(actual[index].includes(name), `Grant order at ${index}: ${actual[index]}`));
  };
  const expectField = async (dialog, label, expected) => {
    const content = await field(dialog, label).innerText();
    assert(content.includes(expected), `${label} should include ${JSON.stringify(expected)}: ${content}`);
  };
  const dismiss = async dialog => {
    await dialog.getByRole('button', { name: 'Dismiss', exact: true }).click();
    await dialog.waitFor({ state: 'hidden' });
    await tab.locator('dialog.modal--drawer').waitFor({ state: 'detached' });
  };
  const checkConfirmation = async grant => {
    const dialog = confirmation();
    await dialog.waitFor();
    const text = await dialog.innerText();
    assert(text.includes(grant.client.name) && !text.includes(grant.id), 'Confirmation should identify the client by name');
    return dialog;
  };

  try {
    await tab.setViewportSize({ width: 2296, height: 1361 });
    await tab.addInitScript(summary => {
      if (!sessionStorage.getItem('fixture-grants-initialized')) {
        localStorage.setItem('remote-mcp.locale', 'en');
        localStorage.setItem('remote-mcp.theme', 'system');
        localStorage.removeItem('remote-mcp.grants.view');
        sessionStorage.setItem('fixture-grants-initialized', '1');
      }
      window.EventSource = class extends EventTarget {
        static CLOSED = 2;
        readyState = 1;
        constructor() {
          super();
          window.deliverFixtureEvent = (name, message) => this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(message) }));
          queueMicrotask(() => {
            window.deliverFixtureEvent('ready', summary);
            window.fixtureEventsReady = true;
          });
        }
        close() { this.readyState = window.EventSource.CLOSED; }
      };
    }, summary);
    await tab.route('**/api/**', route => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      if (!['GET', 'HEAD', 'OPTIONS'].includes(request.method())) writes.push(`${request.method()} ${pathname}`);
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/tokens') return route.fulfill({ json: { tokens: [], devices, toolGroups: [] } });
      if (pathname === '/api/grants' && request.method() === 'GET') {
        if (readStatus !== 200) return route.fulfill({
          status: readStatus, contentType: 'application/problem+json',
          json: { code: readStatus === 403 ? 'forbidden' : 'request_failed' },
        });
        return route.fulfill({
          json: {
            grants,
            mcpUrl: origin + '/mcp',
            devices,
          },
        });
      }
      if (pathname.startsWith('/api/grants/') && pathname.endsWith('/device-scope') && request.method() === 'PUT') {
        const id = decodeURIComponent(pathname.slice('/api/grants/'.length, -'/device-scope'.length));
        const { deviceScope, expectedScopeRevision } = request.postDataJSON();
        const target = grants.find(grant => grant.id === id);
        if (!expectedScopeRevision) return route.fulfill({ status: 400, contentType: 'application/problem+json', body: JSON.stringify({ status: 400, code: 'invalid_request' }) });
        if (!target || target.scopeRevision !== expectedScopeRevision) {
          return route.fulfill({ status: 409, contentType: 'application/problem+json', body: JSON.stringify({ status: 409, code: 'device_scope_conflict' }) });
        }
        const scopeRevision = `srev_${id}_${writes.length}`;
        grants = grants.map(grant => grant.id === id ? { ...grant, deviceScope, scopeRevision } : grant);
        return route.fulfill({ json: { ok: true, noticeCode: 'grant_scope_updated', scopeRevision } });
      }
      if (pathname.startsWith('/api/grants/') && request.method() === 'DELETE') {
        const id = decodeURIComponent(pathname.slice('/api/grants/'.length));
        grants = grants.filter(grant => grant.id !== id);
        return route.fulfill({ json: { noticeCode: 'grant_revoked' } });
      }
      return route.fulfill({ status: 404, json: { code: 'not_found' } });
    });

    await tab.goto(origin + '/grants');
    await tab.waitForFunction(() => window.fixtureEventsReady);
    await tab.getByRole('table', { name: 'Grants', exact: true }).waitFor();
    const issued = card('Active client').locator('time').first();
    const issueTime = await issued.innerText();
    assert(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(issueTime), 'Grant table must show an absolute issue time');
    equal(await cards().getByText('Most recent', { exact: true }).count(), 0, 'Misleading activity badge');
    await tab.getByRole('columnheader', { name: 'Last issued/refreshed' }).waitFor();
    await tab.getByRole('button', { name: 'Card view', exact: true }).click();
    await expectOrder(['Active client', 'Middle client', 'Oldest client']);
    equal(await issued.innerText(), issueTime, 'Card and list issue times');
    equal(await tab.getByRole('table', { name: 'Grants', exact: true }).count(), 0, 'Selected card view');
    equal(await cards().getByText('Most recent', { exact: true }).count(), 0, 'Most recent badge count');
    const activeCard = card('Active client');
    for (const text of ['Issued at', 'Device access', 'Last issued/refreshed', 'Refresh expires']) {
      assert((await activeCard.innerText()).includes(text), `Card summary omitted ${text}`);
    }
    for (const text of [newest.id, newest.ownerUserId, newest.client.id, newest.client.authMethod, redirectUri, 'Redirect URIs']) {
      assert(!(await activeCard.innerText()).includes(text), `Card summary includes detailed field ${text}`);
    }
    await card('Oldest client').getByText('Access expires', { exact: true }).waitFor();

    const trigger = activeCard.getByRole('button', { name: 'Details', exact: true });
    await trigger.click();
    let dialog = drawer('Active client');
    await dialog.waitFor();
    assert(!await field(dialog, 'Grant ID').isVisible(), 'Grant ID should be collapsed by default');
    await dialog.getByText('OAuth client and grant details', { exact: true }).click();
    for (const [label, expected] of [
      ['Grant ID', newest.id], ['Email', newest.email],
      ['Client ID', newest.client.id], ['Registration', 'Dynamic'], ['Auth method', newest.client.authMethod],
      ['Redirect URIs', redirectUri], ['Redirect URIs', newest.client.redirectUris[1]],
      ['Grant types', 'authorization_code'], ['Grant types', 'refresh_token'],
    ]) await expectField(dialog, label, expected);
    equal(await dialog.locator('.side-drawer-heading time').getAttribute('datetime'), newest.issuedAt, 'Issued at');
    for (const [label, value] of [['Last issued/refreshed', newest.lastUsedAt], ['Refresh expires', newest.expiresAt],
      ['Absolute expiry', newest.absoluteExpiresAt]]) {
      equal(await field(dialog, label).locator('time').getAttribute('datetime'), value, `${label} timestamp`);
    }
    await dismiss(dialog);
    assert(await trigger.evaluate(button => document.activeElement === button), 'Dismiss did not return focus to the details button');

    equal(await activeCard.getByRole('button', { name: 'Revoke grant', exact: true }).count(), 0, 'Read-only card');
    await trigger.click();
    await dialog.getByRole('button', { name: 'Revoke grant', exact: true }).click();
    let confirm = await checkConfirmation(newest);
    await confirm.getByRole('button', { name: 'Cancel', exact: true }).click();
    await confirm.waitFor({ state: 'hidden' });
    equal(JSON.stringify(writes), '[]', 'Canceled card revocation writes');

    await tab.getByRole('button', { name: 'Compact list', exact: true }).click();
    await tab.getByRole('table', { name: 'Grants', exact: true }).waitFor();
    await expectOrder(['Active client', 'Middle client', 'Oldest client']);
    await card('Middle client').getByRole('button', { name: 'Middle client', exact: true }).click();
    dialog = drawer('Middle client');
    await dialog.waitFor();
    await dialog.getByText('OAuth client and grant details', { exact: true }).click();
    await expectField(dialog, 'Grant ID', middle.id);
    await tab.keyboard.press('Escape');
    await dialog.waitFor({ state: 'hidden' });
    await tab.locator('dialog.modal--drawer').waitFor({ state: 'detached' });
    assert(await card('Middle client').getByRole('button', { name: 'Middle client', exact: true })
      .evaluate(button => document.activeElement === button), 'Escape did not return focus to the client name');

    await tab.reload();
    await tab.waitForFunction(() => window.fixtureEventsReady);
    await tab.getByRole('table', { name: 'Grants', exact: true }).waitFor();
    await expectOrder(['Active client', 'Middle client', 'Oldest client']);
    await tab.setViewportSize({ width: 390, height: 844 });
    assert(!await tab.locator('.view-toggle').isVisible(), 'Mobile card layout exposed a redundant view toggle');
    assert(await tab.locator('.grant-toolbar').evaluate(bar => bar.offsetHeight <= 44 && bar.scrollWidth <= bar.clientWidth),
      'Mobile search and endpoint copy should share one row');
    assert(!await tab.evaluate(() => document.documentElement.scrollWidth > window.innerWidth), 'Mobile list overflows horizontally');
    await card('Active client').getByRole('button', { name: 'Details', exact: true }).click();
    dialog = drawer('Active client');
    await dialog.waitFor();
    await dialog.getByText('OAuth client and grant details', { exact: true }).click();
    await expectField(dialog, 'Redirect URIs', redirectUri);
    assert(!await tab.evaluate(() => document.documentElement.scrollWidth > window.innerWidth), 'Mobile drawer overflows the page');

    newest.client.authMethod = 'private_key_jwt';
    await emitGrants();
    await field(dialog, 'Auth method').getByText('private_key_jwt', { exact: true }).waitFor();
    await dialog.getByRole('button', { name: 'Revoke grant', exact: true }).click();
    confirm = await checkConfirmation(newest);
    await confirm.getByRole('button', { name: 'Cancel', exact: true }).click();
    await confirm.waitFor({ state: 'hidden' });
    equal(JSON.stringify(writes), '[]', 'Canceled drawer revocation writes');

    await card('Active client').getByRole('button', { name: 'Details', exact: true }).click();
    dialog = drawer('Active client');
    await dialog.waitFor();
    await dialog.getByRole('button', { name: 'Revoke grant', exact: true }).click();
    confirm = await checkConfirmation(newest);
    await confirm.getByRole('button', { name: 'Revoke', exact: true }).click();
    await card('Active client').waitFor({ state: 'detached' });
    equal(JSON.stringify(writes), JSON.stringify(['DELETE /api/grants/grant-active%2Bselected']), 'Confirmed revocation writes');
    await expectOrder(['Middle client', 'Oldest client']);

    await card('Middle client').getByRole('button', { name: 'Middle client', exact: true }).click();
    dialog = drawer('Middle client');
    await dialog.waitFor();
    grants = grants.filter(grant => grant.id !== middle.id);
    await emitGrants();
    await card('Middle client').waitFor({ state: 'detached' });
    await dialog.waitFor({ state: 'hidden' });
    await expectOrder(['Oldest client']);
    equal(await cards().getByText('Most recent', { exact: true }).count(), 0, 'Single grant recent badge');
    equal(writes.length, 1, 'Inventory updates issued writes');

    const name = 'Twin clients';
    const twin = { ...middle, id: 'grant-12345678', client: { ...middle.client, name } };
    const other = { ...twin, id: 'grant-87654321', issuedAt: '2025-01-01T00:00:00.123Z' };
    grants = [twin, other];
    await emitGrants();
    const firstTwin = cards().filter({ hasText: '#12345678' });
    await firstTwin.waitFor();
    await cards().filter({ hasText: '#87654321' }).waitFor();
    for (const colorScheme of ['light', 'dark']) {
      await tab.emulateMedia({ colorScheme });
      await tab.locator(`html[data-theme="${colorScheme}"]`).waitFor();
      for (const [width, height] of [[1366, 768], [1200, 800], [970, 768], [768, 844], [390, 844], [320, 670]]) {
        await tab.setViewportSize({ width, height });
        const bounds = await firstTwin.boundingBox();
        assert(bounds.height < 145, `Grant list is too tall at ${width}: ${bounds.height}`);
        assert(await inventory().evaluate(el => el.scrollWidth <= el.clientWidth + 1), `Grant list overflow at ${width}`);
      }
      await tab.setViewportSize({ width: colorScheme === 'light' ? 1366 : 390, height: colorScheme === 'light' ? 768 : 844 });
      const search = tab.getByRole('searchbox', { name: 'Search grants' });
      await search.fill(twin.id);
      equal(await cards().count(), 1, 'Search should only match one of two grants');
      await firstTwin.getByRole('button', { name, exact: true }).press('Enter');
      dialog = tab.getByRole('dialog', { name: /Twin clients.*#12345678/ });
      await dialog.waitFor();
      await dialog.getByRole('button', { name: 'Edit', exact: true }).click();
      equal(await dialog.getByRole('button', { name: 'Revoke grant', exact: true }).count(), 0, 'Revoke must be hidden while editing');
      const save = dialog.getByRole('button', { name: 'Save', exact: true });
      const saveStart = await save.boundingBox();
      assert(saveStart.y + saveStart.height <= tab.viewportSize().height, 'Edit actions are below the fold');
      await dialog.locator('[data-scope-device="pc-31"] input').check();
      equal((await save.boundingBox()).y, saveStart.y, 'Save moved when reading a long device list');
      await dialog.getByText(/1 added, 0 removed/).waitFor();
      await tab.keyboard.press('Escape');
      await tab.getByRole('alertdialog').getByRole('button', { name: 'Cancel' }).click();
      assert(await dialog.locator('[data-scope-device="pc-31"] input').isChecked(), 'Dismissal lost the dirty draft');
      await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
      other.lastUsedAt = '2026-12-20T00:00:00Z';
      await emitGrants();
      await dialog.getByRole('button', { name: 'Revoke grant', exact: true }).click();
      confirm = await checkConfirmation(twin);
      assert((await confirm.innerText()).includes('#12345678'), 'Reordered results changed the revocation target');
      await confirm.getByRole('button', { name: 'Cancel', exact: true }).click();
      await search.fill('');
      await cards().filter({ hasText: '#87654321' }).waitFor();
    }
    equal(writes.length, 1, 'Review and discard must not issue writes');
    grants = [oldest];
    await tab.evaluate(() => localStorage.setItem('remote-mcp.locale', 'zh-CN'));
    await tab.reload();
    await tab.getByRole('table', { name: '授权', exact: true }).waitFor();
    await card('Oldest client').getByRole('button', { name: '详情', exact: true }).click();
    dialog = drawer('Oldest client');
    await dialog.waitFor();
    await dialog.getByText('OAuth 客户端与授权详情', { exact: true }).click();
    await dialog.getByText('授权 ID', { exact: true }).waitFor();
    await dialog.getByRole('button', { name: '关闭', exact: true }).click();
    await dialog.waitFor({ state: 'hidden' });
    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.goto(origin + '/tokens');
    await tab.locator('.sidebar-rail a.nav-link[href="/grants"]').click();
    await card('Oldest client').getByRole('button', { name: '详情', exact: true }).click();
    await dialog.getByRole('button', { name: '编辑', exact: true }).click();
    await dialog.locator('input[type=radio][value=selected]').check();
    const device = dialog.locator('[data-scope-device="pc-31"] input');
    await device.uncheck();
    await tab.goBack();
    await tab.getByRole('alertdialog').getByRole('button', { name: '取消', exact: true }).click();
    assert(!await device.isChecked(), 'Back cancellation changed the grant draft');
    readStatus = 403;
    await emitGrants();
    await dialog.waitFor({ state: 'hidden' });
    equal(await cards().count(), 0, 'Forbidden grants are still displayed');
    readStatus = 503;
    await emitGrants();
    await tab.getByRole('alert').filter({ hasText: /请求失败/ }).waitFor();
    equal(await cards().count(), 0, 'Failed retry restored forbidden grants');
    equal(writes.length, 1, 'Denied grant edits should not be submitted');
    assert(errors.length === 0, `Page errors: ${errors.join('; ')}`);
    return 'Grant summaries, sorting, saved list view, live details, responsive layout, and confirmed revocation passed';
  } catch (error) {
    throw new Error(`${error.message}\n${await tab.locator('body').innerText()}\n${errors.join('\n')}`);
  } finally {
    await tab.close();
  }
}
