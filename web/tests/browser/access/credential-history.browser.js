// Run with playwright-cli run-code --filename=tests/browser/access/credential-history.browser.js against local Vite.
async root => {
  const origin = new URL(root.url()).origin;
  const tab = await root.context().newPage();
  tab.setDefaultTimeout(5000);
  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  const errors = [];
  tab.on('pageerror', error => errors.push(error.message));
  const session = {
    authScope: 'h'.repeat(43), userId: 'user', username: 'user', displayName: 'Owner', role: 'user',
    authMode: 'proxy_header', authMethod: 'proxy_header', canLogout: false, hasPassword: false,
    devices: [], pendingApprovalCount: 0, sudoUntil: null,
  };
  const devices = ['pc', 'nas'].map(id => ({ id, enabled: true, mcpVisible: true, description: id }));
  const createdAt = '2026-01-02T12:34:56Z';
  const records = Array.from({ length: 24 }, (_, i) => ({
    id: String(i).padStart(8, '0'), name: 'History fixture', ownerUserId: 'user', ownerDisplayName: 'Owner',
    scopeRevision: 'revision-v1', deviceScope: { mode: 'selected', devices: { pc: { visibility: 'inherit' } } },
  }));
  const grants = records.map(item => ({
    ...item, id: 'grant-' + item.id, issuedAt: createdAt, lastUsedAt: createdAt, email: 'owner@example.test',
    expiresAt: '2029-01-01T00:00:00Z', absoluteExpiresAt: '2030-01-01T00:00:00Z', refreshable: true,
    client: { id: 'client', name: item.name, static: true, authMethod: 'none', redirectUris: [], grantTypes: [] },
  }));
  const tokens = records.map(item => ({
    ...item, id: 'pat-' + item.id, grantId: 'pat-grant-' + item.id, createdAt, expired: false, allowedTools: [],
  }));
  const resources = { grants, tokens };
  let delayedRead;
  let failedRead;
  const dialog = tab.getByRole('dialog');
  const confirmation = tab.getByRole('alertdialog');
  const button = (host, name) => host.getByRole('button', { name, exact: true });
  const results = [];
  try {
    await tab.addInitScript(summary => {
      localStorage.setItem('remote-mcp.locale', 'zh-CN');
      localStorage.setItem('remote-mcp.tokens.view', 'compact');
      localStorage.setItem('remote-mcp.grants.view', 'compact');
      window.EventSource = class extends EventTarget {
        constructor() {
          super();
          queueMicrotask(() => this.dispatchEvent(new MessageEvent('ready', { data: JSON.stringify(summary) })));
        }
        close() {}
      };
    }, session);
    await tab.emulateMedia({ reducedMotion: 'reduce' });
    await tab.route('**/api/**', async route => {
      const req = route.request();
      const { pathname } = new URL(req.url());
      if (req.method() !== 'GET') {
        errors.push(`Unexpected ${req.method()} ${pathname}`);
        return route.fulfill({ status: 405 });
      }
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/account') return route.fulfill({ json: {
        ...session, oauthEnabled: true, providers: [], identities: [],
      } });
      if (pathname === delayedRead?.path) await delayedRead.release.promise;
      if (pathname === failedRead?.path) return route.fulfill({
        status: failedRead.status, contentType: 'application/problem+json',
        json: { code: failedRead.status === 403 ? 'forbidden' : 'request_failed' },
      });
      if (pathname === '/api/grants') return route.fulfill({ json: { grants: resources.grants, devices, mcpUrl: origin + '/mcp' } });
      if (pathname === '/api/tokens') return route.fulfill({ json: { tokens: resources.tokens, devices, toolGroups: [] } });
      return route.fulfill({ status: 404 });
    });
    for (const [field, label, edit] of [['grant', '管理授权', '编辑'], ['token', '管理令牌', '编辑设备范围']]) {
      const resource = field + 's';
      const list = origin + '/' + resource;
      const destination = resources[resource].at(-1);
      const detail = list + '?' + field + '=' + destination.id;
      const row = tab.locator(`#${field}-${destination.id}`);
      const manage = tab.getByRole('link', { name: label, exact: true });
      const apiPath = '/api/' + resource;
      const holdForward = async () => {
        delayedRead = { path: apiPath, release: Promise.withResolvers() };
        await Promise.all([tab.waitForRequest(origin + apiPath), tab.goForward()]);
        await tab.waitForURL(detail);
        await tab.getByRole('status').filter({ hasText: /正在加载授权列表|正在读取访问令牌/ }).waitFor();
        assert(!await dialog.count() && !await confirmation.count(), 'Stale details available before verification');
        assert(await row.evaluate(el => !!el.closest('[inert]')), 'Unverified row was actionable');
      };
      const releaseRead = () => {
        delayedRead.release.resolve();
        delayedRead = undefined;
      };
      const verifyReadOnly = async () => {
        await tab.waitForURL(detail);
        await dialog.waitFor();
        await button(dialog, edit).waitFor();
        assert((await dialog.innerText()).includes('#00000023'), 'Forward opened another same-name credential');
        assert(!await confirmation.count() && !await dialog.locator('input, .device-scope-editor').count(),
          'Forward restored a confirmation, editor or secret');
      };
      for (const [width, height] of [[1366, 768], [390, 844]]) {
        await tab.setViewportSize({ width, height });
        const account = width === 1366 ? '/account' : '/account?section=security';
        await tab.goto(origin + account);
        await manage.click();
        await tab.waitForURL(list);
        const search = tab.getByRole('searchbox');
        await search.fill('History');
        const trigger = button(row, width === 1366 ? '详情' : destination.name);
        await trigger.scrollIntoViewIfNeeded();
        await trigger.focus();
        const top = (await trigger.boundingBox()).y;
        const source = await tab.evaluate(() => history.state.key);
        const verifyList = async () => {
          await tab.waitForURL(list);
          await dialog.waitFor({ state: 'hidden' });
          await tab.waitForFunction(() => document.activeElement?.matches('.access-title, .access-actions button'));
          assert(await trigger.evaluate(el => el === document.activeElement), 'Focus did not return to the original trigger');
          assert(Math.abs((await trigger.boundingBox()).y - top) < 2, 'Lost scroll position on return');
          assert(await search.inputValue() === 'History', 'Lost list search on return');
          assert(await tab.evaluate(() => history.state.key) === source, 'Closing created a duplicate list entry');
        };
        await trigger.press('Enter');
        await verifyReadOnly();
        const state = await tab.evaluate(() => history.state.usr);
        const allowed = ['listEntryKey', 'returnTo', 'tokenGrantId'];
        assert(state.listEntryKey === source && state.returnTo === account
          && Object.keys(state).every(key => allowed.includes(key)), 'Detail history contains non-navigation data');
        if (field === 'token') assert(state.tokenGrantId === destination.grantId, 'Missing token generation');
        await tab.goBack();
        await verifyList();
        await holdForward();
        await tab.goBack();
        await verifyList();
        const completed = tab.waitForResponse(origin + apiPath);
        releaseRead();
        await completed;
        await verifyList();
        await tab.goForward();
        await verifyReadOnly();
        await button(dialog, edit).click();
        const nas = dialog.locator('[data-scope-device="nas"] input');
        await nas.check();
        await tab.goBack();
        await button(confirmation, '取消').click();
        await tab.waitForURL(detail);
        assert(await nas.isChecked(), 'Cancelling Back replaced a scope draft');
        await tab.goBack();
        await button(confirmation, '放弃修改').click();
        await verifyList();
        await tab.goForward();
        await verifyReadOnly();
        await button(dialog, field === 'grant' ? '吊销授权' : '轮换令牌').click();
        await confirmation.waitFor();
        await tab.waitForURL(list);
        await tab.goForward();
        await verifyReadOnly();
        if (width === 1366) await button(dialog, '关闭').click();
        else await tab.keyboard.press('Escape');
        await verifyList();
        await tab.goBack();
        await tab.waitForURL(origin + account);
        await manage.waitFor();
        await tab.getByRole('tab', { name: '账户安全', selected: true }).waitFor();
        await tab.goForward();
        await tab.waitForURL(list);
        await row.waitFor();
        await tab.goForward();
        await verifyReadOnly();
        await tab.goBack();
        await tab.waitForURL(list);
        await tab.waitForFunction(id => document.activeElement?.closest('[id]')?.id === id,
          `${field}-${destination.id}`);
        await button(tab, '返回 账户设置').click();
        await tab.waitForURL(origin + account);
        await manage.waitFor();
        await tab.goForward();
        await tab.waitForURL(list);
        await row.waitFor();
        results.push(resource + ' ' + width);
      }
      failedRead = { path: apiPath, status: 503 };
      await holdForward();
      releaseRead();
      await tab.waitForURL(list);
      await tab.getByRole('alert').filter({ hasText: /请求失败/ }).waitFor();
      assert(!await dialog.count(), 'A failed verification restored a cached credential');
      failedRead = undefined;
      await tab.goForward();
      await verifyReadOnly();
      await tab.goBack();
      await tab.waitForURL(list);

      failedRead = { path: apiPath, status: 403 };
      await holdForward();
      releaseRead();
      await tab.waitForURL(list);
      await tab.getByRole('alert').filter({ hasText: /无权访问/ }).waitFor();
      assert(!await row.count() && !await dialog.count(), 'Denied verification exposed old data');
      failedRead = undefined;
      await button(tab, field === 'grant' ? '刷新授权' : '刷新').click();
      await row.waitFor();

      // Change the server without an SSE event. The cached row still points to the previous credential.
      if (field === 'grant') resources.grants = grants.slice(0, -1);
      else resources.tokens = tokens.map(item => item !== destination ? item
        : { ...item, grantId: 'replacement', scopeRevision: 'revision-v2', allowedTools: ['read_file'] });
      await holdForward();
      releaseRead();
      await tab.waitForURL(list);
      if (field === 'grant') await row.waitFor({ state: 'detached' });
      else {
        await tab.setViewportSize({ width: 1366, height: 768 });
        await row.getByText('read_file', { exact: true }).waitFor();
      }
      assert(!await dialog.count() && !await confirmation.count(), 'Forward reopened an invalidated credential');
      await tab.getByRole('searchbox').and(tab.locator(':focus')).waitFor();
      await tab.goto(detail);
      if (field === 'grant') await tab.waitForURL(list);
      else {
        await verifyReadOnly();
        await button(dialog, '关闭').click();
        await tab.waitForURL(list);
      }
      assert(!await dialog.count(), 'Closing a direct link left the detail open');
    }
    assert(!errors.length, errors.join('\n'));
    return results;
  } finally {
    delayedRead?.release.resolve();
    await tab.close();
  }
}
