// Run with playwright-cli run-code --filename=tests/browser/access/credential-return.browser.js against local Vite.
async page => {
  const origin = new URL(page.url()).origin;
  const results = [];
  const createdAt = '2026-01-02T12:34:56Z';
  const devices = ['pc', 'nas'].map(id => ({
    id, generation: 'original-' + id, description: id, platform: 'linux', online: true, enabled: true,
    workspace: '/home/' + id, shell: '/bin/sh', mcpVisible: true, configStatus: 'applied', redactionMode: 'off',
  }));
  const terms = { token: 'PrivateBuild', grant: 'PrivateTrust', other: 'PrivateArchive' };
  const records = Array.from({ length: 26 }, (_, index) => ({
    id: String(index).padStart(8, '0'), ownerDisplayName: 'Owner', ownerUserId: 'owner', scopeRevision: 'revision-v1',
    deviceScope: { mode: 'selected', devices: { pc: { visibility: 'inherit' } } },
  }));
  const grants = records.map((item, index) => ({
    ...item, id: 'g-' + item.id, issuedAt: createdAt, lastUsedAt: createdAt, email: 'owner@example.test',
    expiresAt: '2030-01-01T00:00:00Z', absoluteExpiresAt: '2030-02-01T00:00:00Z', refreshable: true,
    client: { id: 'client', name: index < 24 ? terms.grant : terms.other, static: true, authMethod: 'none', redirectUris: [], grantTypes: [] },
  }));
  const tokens = records.map((item, index) => ({
    ...item, id: 'p-' + item.id, name: index < 24 ? terms.token : terms.other, grantId: 'pat-' + item.id,
    createdAt, expired: index === 0 || index >= 24, allowedTools: [],
  }));

  for (const [locale, width, height] of [['zh-CN', 1366, 768], ['en', 390, 844], ['en', 1366, 768], ['zh-CN', 320, 650]]) {
    const tab = await page.context().newPage();
    const errors = [];
    const check = (ok, message) => { if (!ok) throw new Error(`${locale} ${width} ${tab.url()}: ${message}`); };
    const session = {
      authScope: 'c'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user',
      authMode: 'proxy_header', authMethod: 'proxy_header', devices, pendingApprovalCount: 0, sudoUntil: null,
    };
    const active = { grants, tokens };
    let expectedDelete = '';
    const writes = [];
    tab.setDefaultTimeout(6000);
    tab.on('pageerror', error => errors.push(error.message));
    try {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ reducedMotion: 'reduce' });
      await tab.addInitScript(({ locale, session }) => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.tokens.view', 'compact');
        localStorage.setItem('remote-mcp.grants.view', 'compact');
        window.EventSource = class extends EventTarget {
          constructor() {
            super();
            window.ready = authScope => this.dispatchEvent(new MessageEvent('ready', { data: JSON.stringify({ ...session, authScope }) }));
            queueMicrotask(() => window.ready(window.newUserScope || session.authScope));
          }
          close() {}
        };
      }, { locale, session });
      await tab.route('**/api/**', async route => {
        const request = route.request();
        const { pathname, search } = new URL(request.url());
        if (Object.values(terms).some(term => search.includes(term))) errors.push('Search leaked to a request');
        if (request.method() !== 'GET') {
          if (request.method() === 'DELETE' && pathname === expectedDelete) {
            writes.push(pathname);
            expectedDelete = '';
            const [, , resource, id] = pathname.split('/');
            active[resource] = active[resource].filter(item => item.id !== id);
            return route.fulfill({ json: { noticeCode: resource === 'tokens' ? 'access_token_revoked' : 'grant_revoked' } });
          }
          errors.push('Unexpected write ' + request.method() + ' ' + pathname);
          return route.fulfill({ status: 405 });
        }
        if (pathname === '/api/session') return route.fulfill({ json: session });
        if (pathname === '/api/devices') return route.fulfill({ json: { devices, updatesConfigured: false } });
        if (pathname === '/api/grants') return route.fulfill({ json: { grants: active.grants, devices, mcpUrl: origin + '/mcp' } });
        if (pathname === '/api/tokens') return route.fulfill({ json: { tokens: active.tokens, devices, toolGroups: [] } });
        return route.fulfill({ status: 404 });
      });
      const privacy = async () => {
        const persisted = await tab.evaluate(() => JSON.stringify([
          location.href, history.state, localStorage, sessionStorage,
          window.navigation?.entries().map(entry => [entry.url, entry.getState()]),
        ]));
        check(Object.values(terms).every(term => !persisted.includes(term)), 'Search leaked to URL, history or storage');
      };
      const focus = async target => target.and(tab.locator(':focus')).waitFor();
      const sidebar = async path => {
        const link = tab.locator(`a.nav-link[href="${path}"]:visible`);
        if (!await link.count()) await tab.locator('.nav-more').click();
        await link.click();
        await tab.waitForURL(origin + path);
      };
      const phone = width < 600;
      const dialog = tab.getByRole('dialog');
      const confirmation = tab.getByRole('alertdialog');
      const device = tab.locator('#device-pc .device-identity-button');
      const deviceLink = tab.locator('.device-auth-toggle');
      const scroll = tab.locator('main [data-page-scroll]');
      const status = tab.locator('.token-toolbar > select');
      const statusChips = tab.locator('.token-toolbar .filter-chip');
      const selectStatus = async index => {
        await status.waitFor({ state: 'attached' });
        if (await status.isVisible()) {
          await status.focus();
          await status.selectOption({ index });
        } else await statusChips.nth(index).click();
      };
      if (width === 390) {
        // Hold the lazy page while the outgoing drawer is still visible under the new URL.
        const module = /\/(?:src\/pages\/access\/tokens\.tsx|assets\/tokens-[\w-]+\.js)(?:\?.*)?$/;
        const { promise, resolve } = Promise.withResolvers();
        await tab.route(module, async route => { await promise; await route.continue(); }, { times: 1 });
        await tab.goto(origin + '/devices');
        await device.click();
        await deviceLink.click();
        const detail = '/tokens?token=' + tokens[1].id;
        const link = tab.locator(`.device-auth-link[href="${detail}"]`);
        try {
          await Promise.all([tab.waitForRequest(module), link.click()]);
          await tab.waitForURL(origin + detail);
          await tab.keyboard.press('Escape');
          await tab.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))));
          check(tab.url() === origin + detail, 'A stale drawer replaced the destination before it loaded');
        } finally {
          resolve();
        }
        await dialog.locator('.access-drawer-heading').waitFor();
        await tab.keyboard.press('Escape');
        await focus(link);
        check(tab.url() === origin + '/devices?device=pc', 'Dismissing a delayed token skipped its source drawer');
      }
      for (const [field, target] of [['grant', grants[23]], ['token', tokens[23]]]) {
        const resource = field + 's';
        const list = '/' + resource;
        const detail = list + '?' + field + '=' + target.id;
        const token = field === 'token';
        const search = tab.locator(`.${field}-toolbar input[type=search]`);
        const row = tab.locator(`#${field}-${target.id}`);
        const trigger = row.locator(phone ? '.access-title' : '.access-actions button');
        const checkList = async (term, count, filter) => {
          await tab.waitForURL(origin + list);
          await search.waitFor();
          await tab.waitForFunction(n => document.querySelectorAll('.access-title').length === n, count);
          check(await search.inputValue() === term, 'Unexpected query');
          if (token) check(await status.inputValue() === filter, 'Unexpected status');
          await privacy();
        };
        await tab.goto(origin + list);
        await checkList('', 26, 'all');
        if (token) await selectStatus(1);
        await search.fill(terms[field]);
        await trigger.scrollIntoViewIfNeeded();
        await trigger.focus();
        const top = await scroll.evaluate(el => el.scrollTop);
        check(top > 0, 'Expected a scrolled credential list');
        const firstKey = await tab.evaluate(() => history.state.key || 'default');
        const checkFirst = async () => {
          await checkList(terms[field], token ? 23 : 24, 'active');
          await focus(trigger);
          check(await tab.evaluate(() => history.state.key || 'default') === firstKey, 'Back replaced the list entry');
          check(Math.abs(await scroll.evaluate(el => el.scrollTop) - top) < 2, 'Back lost the scroll position');
        };
        await trigger.press('Enter');
        await tab.waitForURL(origin + detail);
        await dialog.waitFor();
        await privacy();
        await tab.keyboard.press('Escape');
        await checkFirst();
        await sidebar('/devices');
        await device.waitFor();
        await tab.goBack();
        await checkFirst();
        await tab.goForward();
        await device.waitFor();
        await tab.goBack();
        await checkFirst();
        await tab.goForward();
        await device.waitFor();
        await sidebar(list);
        await checkList('', 26, 'all');
        if (!phone) await tab.locator('.view-toggle-button').first().click();
        await search.fill(terms.other);
        if (token) await selectStatus(2);
        await checkList(terms.other, 2, 'expired');
        await tab.goBack();
        await device.waitFor();
        await tab.goBack();
        await checkFirst();
        check(await row.evaluate(el => el.tagName === 'TR'), 'A later visit replaced the earlier view');
        await tab.goForward();
        await device.waitFor();
        await tab.goForward();
        await checkList(terms.other, 2, 'expired');
        await focus(token ? (await status.isVisible() ? status : statusChips.nth(2)) : search);
        if (!phone) check(await tab.locator('.access-card').count() === 2, 'The card view did not return');

        await tab.goBack();
        await device.click();
        await deviceLink.click();
        const link = tab.locator(`.device-auth-link[href="${detail}"]`);
        const drawerKey = await tab.evaluate(() => history.state.key);
        const checkDevice = async () => {
          await tab.waitForURL(origin + '/devices?device=pc');
          await focus(link);
          check(await tab.evaluate(() => history.state.key) === drawerKey, 'The device entry was replaced');
        };
        await link.click();
        await tab.waitForURL(origin + detail);
        await dialog.locator('.grant-detail-section-header button').click();
        const nas = dialog.locator('[data-scope-device="nas"] input');
        await nas.check();
        await tab.keyboard.press('Escape');
        await confirmation.locator('button:not(.danger)').click();
        check(await nas.isChecked(), 'Cancelling dismissal lost the draft');
        await tab.goBack();
        await confirmation.locator('button.danger').click();
        await checkDevice();
        await tab.goForward();
        await tab.waitForURL(origin + detail);
        await dialog.locator('.grant-detail-section-header button').waitFor();
        check(!await nas.count() && !await confirmation.count(), 'Forward revived a draft or confirmation');
        const actions = dialog.locator('.grant-detail-actions');
        await actions.locator('button').first().click();
        await confirmation.waitFor();
        check(tab.url() === origin + detail, 'Confirmation navigated away from the credential');
        await tab.keyboard.press('Escape');
        await confirmation.waitFor({ state: 'hidden' });
        await focus(actions.locator('button').first());
        await tab.keyboard.press('Escape');
        await checkDevice();
        await link.click();
        await actions.locator('button.danger').click();
        await confirmation.waitFor();
        expectedDelete = '/api/' + resource + '/' + target.id;
        await confirmation.locator('button.danger').click();
        await tab.waitForURL(origin + '/devices?device=pc');
        await deviceLink.waitFor();
        check(!expectedDelete && !await link.count(), 'Revocation did not remove the reviewed credential');
        results.push([locale, width, field, top]);
      }
      check(writes.length === 2, 'Unexpected number of mocked revocations');
      await tab.goto(origin + '/grants');
      await tab.locator('.grant-toolbar input').fill(terms.grant);
      await sidebar('/tokens');
      await selectStatus(1);
      await tab.locator('.token-toolbar input').fill(terms.token);
      await sidebar('/devices');
      await device.waitFor();
      session.authScope = 'z'.repeat(43);
      session.userId = 'another';
      await tab.addInitScript(scope => { window.newUserScope = scope; }, session.authScope);
      await Promise.all([tab.waitForEvent('load'), tab.evaluate(scope => window.ready(scope), session.authScope)]);
      await device.waitFor();
      await tab.goBack();
      await tab.waitForURL(origin + '/tokens');
      check(!await tab.locator('.token-toolbar input').inputValue() && await status.inputValue() === 'all', 'Another identity inherited filters');
      await tab.goBack();
      await tab.waitForURL(origin + '/grants');
      check(!await tab.locator('.grant-toolbar input').inputValue(), 'Another identity inherited a grant search');
      await privacy();
      check(!errors.length, errors.join('\n'));
    } finally {
      await tab.close();
    }
  }
  return results;
}
