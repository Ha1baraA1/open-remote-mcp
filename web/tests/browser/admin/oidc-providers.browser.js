// Serve web/ with Vite and run playwright-cli run-code --filename=tests/browser/admin/oidc-providers.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  const errors = [];
  tab.on('pageerror', error => errors.push(error.message));
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const button = (parent, name) => parent.getByRole('button', { name, exact: true });
  const authScope = 'c'.repeat(43);
  const provider = {
    providerId: 'corporate', displayName: 'Corporate SSO', clientId: 'console',
    issuer: 'https://issuer.example.test', clientSecretEnv: 'TEST_SECRET',
    scopes: ['openid'], groupsClaim: 'groups', usernameClaim: 'preferred_username',
    allowedGroups: [], allowedEmails: [], enabled: true, enabledForOAuth: true,
    enabledForConsole: true, allowSignup: true, configVersion: 3, etag: '"v3"',
    redirectUris: [
      'https://console.example.test/auth/oidc/corporate/callback',
      'https://mcp.example.test/oidc/corporate/callback',
    ],
  };
  let builtin = false;
  let registration = false;
  let oauth = true;
  let accountUnavailable = false;
  let providerStatus = 200;
  let emptyProviders = true;
  let pendingProviders = Promise.withResolvers();
  let deletions = 0;
  let writes = 0;
  const path = '/api/admin/oidc-providers';
  const dialog = tab.locator('dialog[open]');
  const editor = tab.getByRole('dialog', { name: 'Edit OIDC provider' });
  const summary = tab.locator('main .oidc-access');
  const available = summary.locator('dd').first();
  const main = tab.getByRole('main');
  const failure = main.getByRole('alert');
  const refresh = button(main, 'Refresh');
  const retry = button(failure, 'Retry');
  const search = main.getByRole('searchbox', { name: 'Search OIDC providers' });

  async function checkEmptyTitle(state, english, chinese) {
    await state.getByRole('heading', { name: english, exact: true }).waitFor();
    await button(tab, 'Switch language').click();
    await button(tab, '简体中文').click();
    await state.getByRole('heading', { name: chinese, exact: true }).waitFor();
    await button(tab, '切换界面语言').click();
    await button(tab, 'English').click();
    await state.getByRole('heading', { name: english, exact: true }).waitFor();
  }

  async function checkReason(scope, message) {
    const help = scope.locator('.oidc-access').getByRole('button');
    const tip = scope.locator('.oidc-access').getByRole('tooltip');
    check(!message.test(await scope.innerText()), 'An explanation was always visible');
    await help.press('Enter');
    await tip.waitFor();
    check(message.test(await tip.innerText()), 'Missing reason for inactive route');
    check(await tip.evaluate(node => {
      const box = node.getBoundingClientRect();
      return box.top >= 0 && box.left >= 0 && box.right <= innerWidth && box.bottom <= innerHeight;
    }), 'Explanation outside the viewport');
    await tab.keyboard.press('Escape');
    await tip.waitFor({ state: 'hidden' });
    check(await scope.isVisible(), 'Closing help also closed the dialog');
  }

  async function checkDetails() {
    const details = button(tab, 'Details');
    await details.press('Enter');
    const drawer = tab.getByRole('dialog', { name: 'OIDC provider details for Corporate SSO' });
    await drawer.waitFor();
    check(!await drawer.locator('input, textarea, select').count(), 'Provider detail was editable');
    check(await drawer.locator('.side-drawer-body').evaluate(node => node.scrollWidth <= node.clientWidth), 'Drawer overflow');
    await checkReason(drawer, /reverse proxy/);
    for (const [index, route] of ['Console', 'MCP OAuth'].entries()) {
      await tab.keyboard.press('Tab');
      const copy = button(drawer, 'Copy ' + route + ' redirect URI');
      check(await copy.evaluate(node => document.activeElement === node), 'Unexpected redirect URI tab order');
      await tab.keyboard.press('Space');
      await tab.waitForFunction(uri => window.lastCopy === uri, provider.redirectUris[index]);
    }
    await tab.keyboard.press('Escape');
    await drawer.waitFor({ state: 'hidden' });
    check(await details.evaluate(node => node === document.activeElement), 'Drawer lost the originating keyboard focus');
  }

  try {
    await tab.addInitScript(scope => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'system');
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: async text => { window.lastCopy = text; } } });
      window.EventSource = class extends EventTarget {
        constructor() {
          super();
          queueMicrotask(() => this.dispatchEvent(new MessageEvent('ready', { data: JSON.stringify({ authScope: scope }) })));
        }
        close() {}
      };
    }, authScope);
    await tab.route('**/api/**', async route => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      const problem = (status, code, body = {}) => route.fulfill({
        status, contentType: 'application/problem+json', body: JSON.stringify({ code, ...body }),
      });
      if (pathname === '/api/session') return route.fulfill({ json: {
        authScope, userId: 'admin', username: 'admin', displayName: 'Admin', role: 'admin', hasPassword: builtin,
        authMode: builtin ? 'builtin' : 'proxy_header', authMethod: builtin ? 'password' : 'proxy_header',
        devices: [], pendingApprovalCount: 0, canLogout: builtin, sudoUntil: null,
      } });
      // Only another account has a binding. The server does not disclose its identity or count.
      if (pathname === '/api/account') {
        if (accountUnavailable) return problem(503, 'action_unconfirmed');
        return route.fulfill({ json: { oauthEnabled: oauth, providers: [], identities: [] } });
      }
      if (pathname === '/api/admin/settings') return route.fulfill({ json: {
        selfRegistrationAvailable: builtin, allowSelfRegistration: registration,
      } });
      if (pathname === path && request.method() === 'GET') {
        await pendingProviders.promise;
        if (providerStatus === 403) return problem(403, 'forbidden');
        if (providerStatus === 503) return problem(503, 'action_unconfirmed');
        return route.fulfill({ json: {
          providers: emptyProviders ? [] : [{ ...provider, redirectUris: provider.redirectUris.slice(0, oauth ? 2 : 1) }],
          canEncryptSecrets: true,
        } });
      }
      if (pathname === path + '/corporate' && request.method() === 'DELETE') {
        if (request.headers()['if-match'] !== provider.etag) errors.push('Missing or stale If-Match');
        deletions++;
        return problem(409, 'oidc_provider_in_use');
      }
      if (pathname === path + '/corporate' && request.method() === 'PUT') {
        if (request.headers()['x-console-reauth-confirm'] !== '1') {
          return problem(403, 'reauth_required', { reauth: { mode: 'proxy_header' } });
        }
        const draft = request.postDataJSON();
        if (draft.providerId !== 'corporate' || draft.configVersion !== 3 || draft.enabled || !draft.enabledForOAuth ||
          !draft.enabledForConsole || !draft.allowSignup || 'clientSecret' in draft || 'clientSecretEnv' in draft) {
          errors.push('Disabling the provider changed unrelated settings or credentials');
        }
        writes++;
        Object.assign(provider, { enabled: false, configVersion: 4, etag: '"v4"' });
        return route.fulfill({ json: provider });
      }
      errors.push(request.method() + ' ' + pathname);
      return problem(404, 'not_found');
    });

    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' });
    await tab.goto(origin + '/admin/oidc-providers');
    await main.locator('.page-frame-body[aria-busy=true] [data-loading-kind=list]').waitFor();
    await main.locator('.loading-toolbar').waitFor();
    check(!await main.locator('[data-empty-kind], [role=alert]').count() && !await main.locator('.page-meta').innerText(),
      'First read claimed a count, empty or failed result');
    pendingProviders.resolve();
    const empty = main.locator('[data-empty-kind=oidc]');
    await checkEmptyTitle(empty, 'No providers configured', '尚未配置提供方');
    check(!await search.count() && !await main.locator('.page-meta').count() && await button(main, 'Add provider').isEnabled(),
      'Unexpected controls or count for an empty provider list');
    providerStatus = 503;
    await refresh.click();
    await retry.waitFor();
    check(!await main.locator('[data-empty-kind], [data-loading-kind], .page-meta, [role=alert] time').count(),
      'A failed empty snapshot still showed an empty state, count or timestamp');
    providerStatus = 200;
    await retry.click();
    await empty.waitFor();
    check(!await failure.count(), 'Retry did not restore the empty provider list');

    await tab.setViewportSize({ width: 390, height: 844 });
    await tab.emulateMedia({ colorScheme: 'dark' });
    emptyProviders = false;
    await refresh.click();
    await search.fill('Corporate');
    await summary.waitFor();
    pendingProviders = Promise.withResolvers();
    providerStatus = 503;
    await refresh.click();
    await main.locator('.page-frame-body[aria-busy=true]').waitFor();
    check(await summary.isVisible() && await search.inputValue() === 'Corporate' && !await main.locator('[data-loading-kind]').count(),
      'Refresh replaced existing providers or search');
    pendingProviders.resolve();
    await failure.locator('time').waitFor();
    check(await summary.isVisible() && await search.inputValue() === 'Corporate' && (await failure.innerText()).includes('Last checked'),
      'Failed refresh lost the provider snapshot, timestamp or search');
    check(await failure.evaluate(node => node.scrollWidth <= node.clientWidth), 'Mobile refresh failure overflow');
    await search.fill('missing');
    check(!await main.locator('[data-empty-kind], [role=alert] time').count(), 'A failed read claimed a valid search result');
    providerStatus = 200;
    await retry.click();
    const noMatches = main.locator('[data-empty-kind=search]');
    await checkEmptyTitle(noMatches, 'No matching OIDC providers', '没有匹配的 OIDC 提供方');
    check(!await failure.count() && !await noMatches.getByRole('button').count(), 'Search duplicated reset or retained a stale error');
    await button(main, 'Clear search').click();
    await summary.waitFor();
    check(await search.evaluate(input => input.value === '' && document.activeElement === input), 'Clear search did not restore focus');

    for (const theme of ['light', 'dark']) {
      await tab.setViewportSize({ width: 1366, height: 768 });
      await tab.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' });
      await tab.goto(origin + '/admin/oidc-providers');
      await button(tab, 'Card view').click();
      await summary.getByText('MCP OAuth', { exact: true }).waitFor();
      check(await tab.evaluate(() => document.documentElement.dataset.theme) === theme, 'System theme mismatch');
      check(await summary.getByText('Console · Signup', { exact: true }).isVisible(), 'Inactive routes missing or duplicated');
      await checkReason(tab.getByRole('main'), /reverse proxy/);
      await checkDetails();
      await button(tab, 'Compact list').click();
      await tab.locator('.admin-oidc-table').waitFor();
      await checkReason(tab.getByRole('main'), /reverse proxy/);
      await checkDetails();
      await tab.setViewportSize({ width: 390, height: 844 });
      await checkDetails();
      await tab.reload();
      await tab.locator('.admin-oidc-table').waitFor();
      await checkDetails();
      await button(tab, 'Card view').click();
      await tab.locator('.oidc-provider-cards').waitFor();
      await checkDetails();
      check(await tab.locator('.oidc-toolbar').evaluate(node => node.scrollWidth <= node.clientWidth), 'Toolbar overflow');

      await button(tab, 'Switch language').click();
      await button(tab, '简体中文').click();
      for (const width of [1366, 390, 320]) {
        await tab.setViewportSize({ width, height: width === 1366 ? 768 : 844 });
        for (const view of ['卡片视图', '紧凑列表']) {
          await button(tab, view).click();
          await summary.getByText('控制台 · 自助建号', { exact: true }).waitFor();
          check(await available.innerText() === 'MCP OAuth', 'Wrong active routes in ' + view);
          await checkReason(tab.getByRole('main'), /反向代理/);
        }
        for (const action of ['详情', '添加提供方', '编辑']) {
          await button(tab, action).click();
          await dialog.locator('.oidc-access').waitFor();
          await checkReason(dialog, /反向代理/);
          if (action === '编辑') {
            check(await dialog.evaluate(node => {
              const id = node.querySelector('input[name="providerId"]');
              const name = node.querySelector('input[name="displayName"]');
              return id.readOnly && getComputedStyle(id).backgroundColor !== getComputedStyle(name).backgroundColor;
            }), 'Read-only provider ID looks editable in ' + theme + ' at ' + width);
          }
          check(await dialog.evaluate(node => {
            const body = node.querySelector('.side-drawer-body, .modal-body');
            return body.scrollWidth <= body.clientWidth && node.scrollWidth <= node.clientWidth;
          }), 'Horizontal overflow at ' + width + ' in ' + action);
          await tab.keyboard.press('Escape');
          await dialog.waitFor({ state: 'hidden' });
        }
      }
      await button(tab, '切换界面语言').click();
      await button(tab, 'English').click();
    }

    await button(tab, 'Add provider').click();
    const addForm = tab.getByRole('dialog', { name: 'Add OIDC provider' });
    await checkReason(addForm, /reverse proxy/);
    check(await addForm.evaluate(node => {
      const boxes = [...node.querySelectorAll('input[type=checkbox]')];
      const actions = [...node.querySelectorAll('.modal-footer > button')];
      return boxes.length === 4 && boxes.every(input => input.checked === (input.name !== 'allowSignup'))
        && actions.every(action => action.offsetTop === actions[0].offsetTop)
        && node.querySelector('.oidc-access').getBoundingClientRect().bottom <= node.querySelector('.modal-footer').getBoundingClientRect().top;
    }), 'Signup defaults changed, the footer wrapped or the access summary was below the fold');
    await addForm.locator('input[name=allowSignup]').check();
    await addForm.locator('.oidc-access-impact').getByText(/Signup requires built-in Console/).waitFor();
    await addForm.locator('input[name=allowSignup]').uncheck();
    await button(addForm, 'Test connection').click();
    check(await addForm.locator('input[name=providerId]').evaluate(input => input.validity.valueMissing),
      'Required provider ID validation was bypassed');
    await button(addForm, 'Cancel').click();
    await button(tab, 'Edit').click();
    await checkReason(editor, /reverse proxy/);
    await editor.locator('input[name=clientId]').fill('renamed');
    check(!await editor.locator('.oidc-access-impact').count(), 'Unrelated edits showed an access warning');
    await editor.locator('input[name=clientId]').fill(provider.clientId);
    await editor.locator('input[name=enabledForOAuth]').uncheck();
    await editor.getByText(/no one will be able to sign in/).waitFor();
    await editor.locator('input[name=enabledForOAuth]').check();
    await button(editor, 'Cancel').click();
    provider.enabledForConsole = false;
    provider.allowSignup = false;
    await tab.reload();
    await button(tab, 'Edit').click();
    check(!await editor.locator('.oidc-access button').count(), 'Unconfigured Console showed a proxy explanation');
    await editor.locator('input[name=enabledForConsole]').check();
    await editor.locator('.oidc-access-impact').filter({ hasText: /reverse proxy/ }).waitFor();
    await editor.locator('input[name=enabledForConsole]').uncheck();
    await button(editor, 'Cancel').click();
    accountUnavailable = true;
    await tab.reload();
    await available.getByText('Unconfirmed').waitFor();
    await summary.getByText('MCP OAuth availability is unconfirmed.').waitFor();
    accountUnavailable = false;
    provider.enabledForConsole = true;
    provider.allowSignup = true;
    await tab.reload();
    await button(tab, 'Delete').click();
    const confirmation = tab.getByRole('alertdialog');
    await confirmation.getByText(/Corporate SSO.*any account/).waitFor();
    await button(confirmation, 'Cancel').click();
    check(deletions === 0, 'Deletion ran on cancel');
    await button(tab, 'Delete').click();
    await button(confirmation, 'Delete').click();
    await tab.getByRole('alert').getByText(/An account in this instance/).waitFor();
    check(!await tab.locator('a[href*="section=identities"]').count(), 'Delete failure asked for a personal unlink');
    await button(tab, 'Review disabling this provider…').click();
    await editor.getByText(/prevent all accounts.*Corporate SSO/).waitFor();
    check(!await editor.locator('input[name=enabled]').isChecked() && !writes && deletions === 1, 'Disable was not a draft');
    await button(editor, 'Save').click();
    const reauth = tab.getByRole('dialog', { name: 'Verify your identity' });
    await button(reauth, 'Cancel').click();
    check(writes === 0, 'Reauthentication cancel still committed the change');
    await button(editor, 'Save').click();
    await button(reauth, 'Confirm').click();
    await dialog.waitFor({ state: 'hidden' });
    await available.getByText('No active route').waitFor();
    await checkReason(tab.getByRole('main'), /Provider disabled/);
    check(writes === 1 && await available.innerText() === 'No active route', 'Disabled provider retained a usable route');

    builtin = true;
    provider.enabled = true;
    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.reload();
    await available.waitFor();
    await checkReason(tab.getByRole('main'), /Self-registration is disabled/);
    check(await available.innerText() === 'Console · MCP OAuth', 'Disabled global signup advertised as available');
    registration = true;
    await tab.reload();
    await summary.getByText('Console · MCP OAuth · Signup', { exact: true }).waitFor();
    check(await summary.locator('dd').count() === 1 && !await summary.getByRole('button').count(),
      'Matching configuration repeated itself or showed an irrelevant help button');
    oauth = false;
    await tab.reload();
    await available.waitFor();
    await checkReason(tab.getByRole('main'), /MCP OAuth is disabled/);
    await summary.getByText('Console · Signup', { exact: true }).waitFor();
    await button(tab, 'Edit').click();
    await editor.locator('input[name=enabledForConsole]').uncheck();
    await editor.locator('.oidc-access-impact').filter({ hasText: /Signup requires built-in Console/ }).waitFor();
    await editor.getByText('No active route').waitFor();
    await editor.locator('input[name=enabledForConsole]').check();
    await button(editor, 'Cancel').click();
    pendingProviders = Promise.withResolvers();
    providerStatus = 403;
    await refresh.click();
    await main.locator('.page-frame-body[aria-busy=true]').waitFor();
    await button(main, 'Edit').click();
    await editor.waitFor();
    pendingProviders.resolve();
    await editor.waitFor({ state: 'detached' });
    await retry.waitFor();
    await summary.waitFor({ state: 'detached' });
    check(!await button(main, 'Edit').count() && await button(main, 'Add provider').isDisabled() &&
      !await main.locator('.oidc-toolbar, .page-meta, [data-empty-kind], [role=alert] time').count(),
      'Revoked admin still has provider data or controls');
    pendingProviders = Promise.withResolvers();
    providerStatus = 503;
    await retry.click();
    await main.locator('.page-frame-body[aria-busy=true]').waitFor();
    pendingProviders.resolve();
    await main.locator('.page-frame-body[aria-busy=false]').waitFor();
    await retry.waitFor();
    check(!await summary.count() && await button(main, 'Add provider').isDisabled(), 'Retry after revocation restored the old snapshot');
    providerStatus = 200;
    await retry.click();
    await summary.waitFor();
    check(!await dialog.count() && !await failure.count(), 'Restoring access reopened the revoked editor or retained an error');
    check(!errors.length, errors.join('; '));
    return 'OIDC loading, empty, search, retry, revocation, route differences, help, editing, keyboard copy and protected writes passed. Chinese and English, both themes at 1366, 390 and 320.';
  } finally {
    pendingProviders.resolve();
    await tab.close();
  }
}
