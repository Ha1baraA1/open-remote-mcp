// Run with playwright-cli run-code --filename=tests/browser/access/credential-states.browser.js against local Vite.
async page => {
  const origin = new URL(page.url()).origin;
  const results = [];
  const session = {
    authScope: 'c'.repeat(43), authMode: 'proxy_header', authMethod: 'proxy_header', role: 'user',
    userId: 'owner', username: 'owner', displayName: 'Owner', devices: [], pendingApprovalCount: 0, sudoUntil: null,
  };
  const createdAt = '2026-01-02T12:34:56Z';
  const shared = { id: 'fixture', ownerDisplayName: 'Owner', ownerUserId: 'owner', scopeRevision: 'r1',
    deviceScope: { mode: 'all', devices: {} } };
  const records = {
    grants: { ...shared, issuedAt: createdAt, lastUsedAt: createdAt, email: 'client@example.test',
      expiresAt: '2030-01-01T00:00:00Z', absoluteExpiresAt: '2030-02-01T00:00:00Z', refreshable: true,
      client: { id: 'client', name: 'Build', static: true, authMethod: 'none', redirectUris: [], grantTypes: [] } },
    tokens: { ...shared, grantId: 'grant', name: 'Build', createdAt, expired: false, allowedTools: [] },
  };
  for (const [locale, colorScheme, width, height] of [
    ['zh-CN', 'dark', 1366, 768], ['en', 'light', 320, 650], ['zh-CN', 'light', 390, 844], ['en', 'dark', 1366, 768],
  ]) {
    const tab = await page.context().newPage();
    const errors = [];
    const check = (ok, message) => { if (!ok) throw new Error(`${locale} ${width} ${tab.url()}: ${message}`); };
    let status = 200;
    let reads = 0;
    let items = [];
    let hold;
    tab.setDefaultTimeout(6000);
    tab.on('pageerror', error => errors.push(error.message));
    try {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      await tab.addInitScript(({ session, locale }) => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.removeItem('remote-mcp.theme');
        window.EventSource = class extends EventTarget {
          constructor() {
            super();
            window.invalidate = name => this.dispatchEvent(new MessageEvent(name, { data: '{}' }));
            queueMicrotask(() => this.dispatchEvent(new MessageEvent('ready', { data: JSON.stringify(session) })));
          }
          close() {}
        };
        window.observations = { mixed: 0, frames: 0, loading: 0 };
        function frame() {
          const body = document.querySelector('main .page-frame-body');
          if (body) {
            const stats = window.observations;
            stats.frames++;
            if (body.querySelector('[data-empty-kind]') && body.querySelector('[role=alert], [data-loading-kind], .access-title')) stats.mixed++;
            const loading = body.querySelector('[data-loading-kind=list]');
            if (loading && loading.checkVisibility({ opacityProperty: true, visibilityProperty: true })) stats.loading++;
          }
          requestAnimationFrame(frame);
        }
        requestAnimationFrame(frame);
      }, { session, locale });
      await tab.route('**/api/**', async route => {
        const req = route.request();
        const { pathname } = new URL(req.url());
        if (req.method() !== 'GET') {
          errors.push('Unexpected write ' + req.method() + ' ' + pathname);
          return route.fulfill({ status: 405 });
        }
        if (pathname === '/api/session') return route.fulfill({ json: session });
        if (pathname !== '/api/grants' && pathname !== '/api/tokens') return route.fulfill({ status: 404 });
        reads++;
        if (hold) await hold.promise;
        if (status !== 200) return route.fulfill({ status, contentType: 'application/problem+json',
          json: { code: status === 403 ? 'forbidden' : 'request_failed' } });
        const mcpUrl = 'https://' + 'long-endpoint-'.repeat(12) + 'example.test/mcp';
        return route.fulfill({ json: pathname === '/api/grants'
          ? { grants: items, devices: [], mcpUrl } : { tokens: items, devices: [], toolGroups: [] } });
      });
      const heading = tab.locator('main h1');
      const body = tab.locator('main .page-frame-body');
      const toolbar = tab.locator('main .page-toolbar');
      const empty = body.locator('[data-empty-kind]');
      const searchEmpty = body.locator('[data-empty-kind=search]');
      const row = body.locator('.access-title');
      const loading = body.locator('[data-loading-kind=list]');
      const search = toolbar.locator('input[type=search]');
      const refresh = tab.locator('main .page-heading-actions button[aria-busy]');
      const alert = body.getByRole('alert');
      const retry = alert.getByRole('button');
      const create = tab.locator('main .create-label');
      const busy = tab.locator('main .page-frame-body[aria-busy=true]');
      const release = () => { hold.resolve(); hold = undefined; };
      const noOverflow = async () => {
        const overflow = await tab.evaluate(() =>
          [...document.querySelectorAll('main, [data-page-scroll], .page-frame-body, .page-toolbar, .empty-state, .notice')]
            .filter(node => node.scrollWidth > node.clientWidth + 1)
            .map(node => [node.className, node.clientWidth, node.scrollWidth, node.innerText.slice(0, 80)]));
        check(!overflow.length, 'Horizontal overflow ' + JSON.stringify(overflow));
      };
      for (const resource of ['tokens', 'grants']) {
        const token = resource === 'tokens';
        const normal = body.locator(`[data-empty-kind="${resource}"]`);
        const item = records[resource];
        const path = origin + '/' + resource;
        const setStatus = async value => {
          const select = toolbar.locator('select');
          if (await select.isVisible()) await select.selectOption(value);
          else await toolbar.locator('.filter-chip').nth(['all', 'active', 'expired'].indexOf(value)).click();
        };
        status = 200;
        items = [];
        hold = Promise.withResolvers();
        await tab.goto(path);
        await heading.waitFor();
        await busy.waitFor();
        await loading.waitFor();
        await tab.locator('main .loading-toolbar[aria-hidden=true]').waitFor();
        await tab.waitForFunction(() => window.observations.loading > 0);
        const bodyStart = (await loading.boundingBox()).y;
        check(!await empty.count() && !await alert.count() && !await create.count(), 'First read exposed an action, error or empty result');
        const title = await heading.innerText();
        await noOverflow();
        release();
        await normal.waitFor();
        check(await heading.innerText() === title && !await loading.count() && !await busy.count(), 'Loading did not settle');
        check(await normal.locator('h2').count() === 1 && !await normal.locator('p').count(), 'Expected one concise inventory title');
        check(await create.count() === Number(token), 'Token creation entry was missing or duplicated');
        if (!token) await normal.locator('.grant-mcp-endpoint button').waitFor();
        await noOverflow();
        status = 503;
        const beforeFailure = reads;
        await refresh.click();
        await alert.waitFor();
        check(reads >= beforeFailure + 2 && !await empty.count() && !await alert.locator('time').count(),
          'A failed empty refresh did not retry or kept a successful empty state');
        status = 200;
        await retry.click();
        await normal.waitFor();
        check(!await alert.count(), 'Successful retry kept an error');
        items = [item];
        await refresh.click();
        await row.waitFor();
        const resultStart = (await body.boundingBox()).y;
        check(Math.abs(bodyStart - resultStart) < 1, 'The first result moved relative to the placeholder');
        if (token) await setStatus('active');
        await search.fill('unmatched');
        await searchEmpty.waitFor();
        check(await tab.getByRole('button', { name: /^(清空搜索|Clear search)$/ }).count() === 1, 'Expected a single clear search action');
        await toolbar.locator('.search-field-clear').click();
        await row.waitFor();
        check(await search.evaluate(el => el === document.activeElement), 'Clearing search lost focus');
        if (token) {
          check(await toolbar.locator('select').inputValue() === 'active', 'Clearing search also cleared the status');
          await search.fill('Build');
          await setStatus('expired');
          await searchEmpty.getByRole('button').click();
          await row.waitFor();
          check(await search.inputValue() === 'Build' && await toolbar.locator('select').inputValue() === 'all', 'Status reset cleared the search');
          await toolbar.locator('select:focus, .filter-chip[aria-pressed=true]:focus').waitFor();
          await tab.locator('main button:has(.create-label)').click();
          const name = tab.getByRole('dialog').locator('input[name=name]');
          await name.fill('Draft');
          items = [];
          await tab.evaluate(resource => window.invalidate(resource), resource);
          await normal.waitFor();
          check(await name.inputValue() === 'Draft' && await create.count() === 1, 'An inventory change discarded the creation draft');
          items = [item];
          await tab.evaluate(resource => window.invalidate(resource), resource);
          await row.waitFor();
          check(await name.inputValue() === 'Draft', 'A refill replaced the creation draft');
          await tab.keyboard.press('Escape');
          await tab.getByRole('alertdialog').locator('button.danger').click();
          await tab.getByRole('dialog').waitFor({ state: 'hidden' });
        }
        await search.fill('Bui');
        const position = await row.boundingBox();
        hold = Promise.withResolvers();
        await tab.evaluate(resource => window.invalidate(resource), resource);
        await busy.waitFor();
        await search.fill('Build');
        check(!await loading.count() && !await empty.count() && await row.isVisible(), 'Refresh replaced a successful list');
        check(Math.abs((await row.boundingBox()).y - position.y) < 1, 'Refreshing shifted the result');
        status = 503;
        release();
        await alert.locator('time').waitFor();
        check(await search.inputValue() === 'Build' && await row.isVisible(), 'A failed refresh lost the query or snapshot');
        await noOverflow();
        await search.fill('unmatched');
        check(!await empty.count() && !await row.count(), 'A failed filtered result was shown as empty');
        status = 200;
        await retry.click();
        await searchEmpty.waitFor();
        await search.fill('Build');
        await row.waitFor();
        if (token) {
          items = [{ ...item, expired: true }];
          await refresh.click();
          await body.locator('.state-dot.warning, .badge.warning').waitFor();
          check(!await empty.count(), 'An expired credential was treated as an empty inventory');
        }
        status = 403;
        await refresh.click();
        await alert.waitFor();
        check(!await row.count() && !await empty.count() && !await search.count() && !await create.count()
          && !await alert.locator('time').count(), 'Access denial retained credentials, filters or actions');
        status = 503;
        await retry.click();
        await alert.waitFor();
        await busy.waitFor({ state: 'hidden' });
        check(!await empty.count() && !await row.count() && !await create.count(), 'Retry after denial showed stale data');
        const stats = await tab.evaluate(() => window.observations);
        check(stats.mixed === 0, 'A sampled frame mixed an empty state with a failure, placeholder or content');
        status = 200;
        await tab.goto(path);
        await row.waitFor();
        check(await tab.evaluate(() => window.observations.loading) === 0, 'A fast response flashed a visible placeholder');
        results.push([locale, colorScheme, width, resource, stats.frames, stats.mixed, bodyStart, resultStart]);
      }
      check(!errors.length, errors.join('\n'));
    } finally {
      hold?.resolve();
      await tab.close();
    }
  }
  return results;
}
