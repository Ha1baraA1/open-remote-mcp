// Run against local Vite with playwright-cli run-code --filename=tests/browser/shared/page-state.browser.js.
async page => {
  const { origin } = new URL(page.url());
  const session = {
    authScope: 'a'.repeat(43), userId: 'owner', displayName: 'Owner', username: 'owner', role: 'admin',
    authMode: 'builtin', authMethod: 'password', hasPassword: true, canLogout: true,
    pendingApprovalCount: 0, devices: [], sudoUntil: null,
  };
  const approvalDefaults = { syncHumanTimeoutSeconds: 60, asyncHumanTimeoutSeconds: 900 };
  const settings = {
    allowSelfRegistration: false, selfRegistrationAvailable: true, agentReleaseConfigured: true, agentReleaseUrl: '',
    approvalDefaults, approvalDefaultsRevision: 'a1',
    executionRetention: { retentionDays: 14, maxRetainedJobs: 500 }, executionRetentionRevision: 'e1',
    outputRedactionRevision: 'r1',
    outputRedaction: { enabled: false, phones: false, publicIPs: false, privateIPs: false, exceptions: [], rules: [] },
  };
  const empty = {
    '/api/session': session,
    '/api/devices': { devices: [], updatesConfigured: true },
    '/api/jobs': { jobs: [], page: 1, total: 0 },
    '/api/approvals': { approvals: [] },
    '/api/approvals/history': { items: [] },
    '/api/grants': { grants: [], devices: [], mcpUrl: origin + '/mcp' },
    '/api/tokens': { tokens: [], devices: [], toolGroups: [] },
    '/api/account': { oauthEnabled: true, providers: [], identities: [] },
    '/api/admin/oidc-providers': { providers: [], canEncryptSecrets: true },
    '/api/admin/users': { users: [] },
    '/api/admin/audit/devices': { devices: [] },
    '/api/admin/policies': { approvalDefaults, scopes: [{ id: '*', name: 'Global' }], groups: [] },
    '/api/admin/settings': settings,
    '/api/admin/maintenance': { paused: false, debugAvailable: true, debugEnabled: false, instanceHost: 'hub.example.test' },
  };
  const devices = [{
    id: 'workstation', generation: 'sample-1', description: 'Build host', platform: 'linux', workspace: '/work', shell: '/bin/sh',
    enabled: true, online: true, mcpVisible: true, redactionMode: 'off', configStatus: 'applied',
    hasContext: false, canRead: true, canEdit: true, canQueue: true, requiresOnline: false, offlineSince: null,
    agent: { version: 'v1.0.0', os: 'linux', arch: 'amd64', variant: 'standard', canUpdate: true },
  }];
  const populated = {
    '/api/devices': { devices, updatesConfigured: true },
    '/api/tokens': { devices, toolGroups: [], tokens: [{
      id: 'fixture', name: 'Sample CLI', grantId: 'sample', scopeRevision: 's1', expired: false, allowedTools: [],
      ownerUserId: 'owner', ownerDisplayName: 'Owner', deviceScope: { mode: 'all', devices: {} }, createdAt: '2026-01-01T00:00:00Z',
    }] },
    '/api/grants': { devices, mcpUrl: origin + '/mcp', grants: [{
      id: 'sample', ownerUserId: 'owner', ownerDisplayName: 'Owner', email: 'owner@example.test', issuedAt: '2026-01-01T00:00:00Z',
      lastUsedAt: '2026-03-01T00:00:00Z', expiresAt: '2099-01-01T00:00:00Z', absoluteExpiresAt: '2099-01-01T00:00:00Z',
      refreshable: false, scopeRevision: 's1', deviceScope: { mode: 'all', devices: {} },
      client: { id: 'desktop', name: 'Desktop client', static: true, authMethod: 'none', redirectUris: [], grantTypes: ['authorization_code'] },
    }] },
    '/api/admin/oidc-providers': { canEncryptSecrets: true, providers: [{
      providerId: 'example', displayName: 'Example SSO', clientId: 'console', issuer: 'https://issuer.example.test',
      clientSecretEnv: 'EXAMPLE', scopes: ['openid'], groupsClaim: 'groups', usernameClaim: 'preferred_username',
      allowedGroups: [], allowedEmails: [], enabled: true, enabledForConsole: true, enabledForOAuth: true,
      allowSignup: false, configVersion: 1, etag: '"v1"', redirectUris: [origin + '/auth/callback', origin + '/oauth/callback'],
    }] },
    '/api/admin/users': { users: [{ userId: 'owner', username: 'owner', displayName: 'Owner', role: 'admin', status: 'active' }] },
  };
  const lists = [
    ['devices', '/devices', '/api/devices'],
    ['versions', '/versions', '/api/devices'],
    ['jobs', '/jobs', '/api/jobs'],
    ['approvals', '/approvals', '/api/approvals'],
    ['history', '/approvals?view=history', '/api/approvals/history'],
    ['grants', '/grants', '/api/grants'],
    ['tokens', '/tokens', '/api/tokens'],
    ['oidc', '/admin/oidc-providers', '/api/admin/oidc-providers'],
    ['users', '/admin/users', '/api/admin/users'],
    ['policies', '/admin/policies', '/api/admin/policies'],
    ['devices', '/admin/audit?kind=devices', '/api/admin/audit/devices'],
  ];
  const createActions = {
    '/devices': /^(New Device|创建设备)$/,
    '/tokens': /^(New token|新建令牌)$/,
    '/admin/users': /^(Create user|创建用户)$/,
    '/admin/oidc-providers': /^(Add provider|添加提供方)$/,
  };
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const passed = [];
  for (const [locale, theme, width, height] of [['zh-CN', 'dark', 1366, 768], ['en', 'light', 320, 640]]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(5000);
    const errors = [];
    tab.on('pageerror', error => errors.push(error.message));
    const main = tab.locator('main');
    const refresh = main.locator('.page-heading-actions button:has(.refresh-label)');
    const loading = main.locator('.page-frame .loading-state');
    const blank = main.locator('.empty-state');
    const failure = main.locator('.notice-error');
    const results = main.locator('.page-frame-body .data-table, .page-frame-body .card-list');
    let api, gate, status, payload, phase;

    async function fits() {
      const overflow = await main.locator('[data-page-scroll], .loading-state, .empty-state, .notice-error, .page-heading').evaluateAll(
        nodes => nodes.filter(el => el.scrollWidth > el.clientWidth + 1).map(el => el.className));
      check(!overflow.length, 'Horizontal overflow in ' + overflow);
    }
    async function firstRead(url, endpoint, data = empty[endpoint]) {
      phase = 'loading ' + url;
      api = endpoint;
      payload = data;
      status = 200;
      gate = Promise.withResolvers();
      await tab.goto(origin + url);
      await loading.waitFor();
      await tab.waitForFunction(() => getComputedStyle(document.querySelector('main .page-frame .loading-state')).opacity === '1');
      check(await loading.evaluate(el => el.role === 'status' && !!el.textContent.trim() &&
        !!el.closest('[aria-busy=true]') && el.getAnimations({ subtree: true }).length === 0), 'Missing loading status or continuous motion');
      check(await tab.evaluate(() => window.initialOpacity === '0'), 'Loading placeholder appeared without a delay');
      check(!await blank.count() && !await failure.count() && await refresh.isDisabled(), 'Loaded or actionable before first read');
      await fits();
      const top = (await main.locator('.page-frame-body').boundingBox()).y;
      gate.resolve();
      gate = null;
      await loading.waitFor({ state: 'detached' });
      await refresh.and(tab.locator('[aria-busy=false]')).waitFor();
      return top;
    }
    async function expectEmpty(kind) {
      const heading = main.locator('[data-empty-kind="' + kind + '"]').getByRole('heading', { name: /\S/ });
      await heading.waitFor();
      check(await heading.getAttribute('aria-live') === 'polite', 'Missing empty state announcement for ' + kind);
      check(!await failure.count() && !await loading.count() && !await main.locator('.loading-toolbar').count(), 'Mixed empty state');
      await fits();
    }
    async function reload(code, action, whilePending) {
      status = code;
      gate = Promise.withResolvers();
      await Promise.all([tab.waitForRequest(req => new URL(req.url()).pathname === api), action.click()]);
      await refresh.and(tab.locator('[aria-busy=true]')).waitFor();
      check(await refresh.isDisabled() && !await loading.count(), 'Refresh replaced existing content or stayed enabled');
      if (whilePending) await whilePending();
      gate.resolve();
      gate = null;
      if (code === 403 && api === '/api/admin/audit/devices') {
        await main.locator('#admin-audit-panel').waitFor({ state: 'detached' });
      } else {
        await refresh.and(tab.locator('[aria-busy=false]')).waitFor();
      }
      if (code !== 200) {
        await failure.waitFor();
        check(!await blank.count() && !await loading.count(), 'Failure displayed alongside normal empty or loading state');
        await fits();
      }
    }
    try {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ reducedMotion: 'reduce', colorScheme: theme });
      await tab.addInitScript(locale => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', 'system');
        window.EventSource = class extends EventTarget { close() {} };
        const observer = new MutationObserver(() => {
          const el = document.querySelector('main .page-frame .loading-state');
          if (!el) return;
          observer.disconnect();
          window.initialOpacity = getComputedStyle(el).opacity;
          const watch = () => {
            if (!el.isConnected) return;
            if (getComputedStyle(el).opacity === '1') window.paintedSkeleton = true;
            else requestAnimationFrame(watch);
          };
          requestAnimationFrame(watch);
        });
        observer.observe(document, { childList: true, subtree: true });
      }, locale);
      await tab.route('**/api/**', async route => {
        const req = route.request();
        const path = new URL(req.url()).pathname;
        if (req.method() !== 'GET' || !Object.hasOwn(empty, path)) {
          errors.push(req.method() + ' ' + path);
          return route.fulfill({ status: 404 });
        }
        if (path !== api) return route.fulfill({ json: empty[path] });
        if (gate) await gate.promise;
        if (status === 200) return route.fulfill({ json: payload });
        return route.fulfill({ status, contentType: 'application/problem+json', json: {
          code: status === 403 ? 'forbidden' : 'request_failed',
        } });
      });

      phase = 'session loading';
      api = '/api/session';
      payload = session;
      status = 200;
      gate = Promise.withResolvers();
      await tab.goto(origin + '/devices');
      const mark = main.locator('.page-loading [role=status] .loading-mark');
      await mark.waitFor();
      check(await mark.evaluate(el => !el.getAnimations({ subtree: true }).length), 'Reduced motion animated the loading mark');
      await tab.emulateMedia({ reducedMotion: 'no-preference' });
      await tab.waitForFunction(() => document.querySelector('.loading-mark .brand-shell').getCTM().a < 0);
      check(await mark.evaluate(el => {
        const logo = el.getBoundingClientRect();
        const shell = el.querySelector('.brand-shell').getBoundingClientRect();
        return el.querySelector('rect').getCTM().a > 0 &&
          Math.abs(shell.left + shell.right - logo.left - logo.right) < 1 &&
          Math.abs(shell.top + shell.bottom - logo.top - logo.bottom) < 1;
      }), 'The loading shell shifted off center or rotated the terminal');
      check(!await tab.locator('.brand-mark').evaluateAll(nodes => nodes.some(el => el.getAnimations({ subtree: true }).length)),
        'The navigation logo animated during loading');
      await fits();
      await tab.emulateMedia({ reducedMotion: 'reduce' });
      gate.resolve();
      gate = null;
      await expectEmpty('devices');
      const github = tab.getByRole('banner').getByRole('link', { name: /GitHub/ });
      check(await github.isVisible() && await github.getAttribute('href') === 'https://github.com/Ha1baraA1/open-remote-mcp' &&
        await github.getAttribute('target') === '_blank' && await github.getAttribute('rel') === 'noopener noreferrer',
        'Header link did not open the project in an isolated tab');

      for (const [kind, url, endpoint] of lists) {
        await firstRead(url, endpoint);
        phase = 'empty ' + url;
        await expectEmpty(kind);
        if (Object.hasOwn(createActions, url)) {
          const create = main.getByRole('button', { name: createActions[url] });
          check(await create.count() === 1 && await create.evaluate(el => !!el.closest('.page-heading-actions')),
            'Expected one create action in the header');
          if (['oidc', 'users', 'devices'].includes(kind)) {
            check(!await main.locator('.page-meta').count(), 'Empty list repeated the count or update time');
          }
          await create.press('Enter');
          const dialog = tab.getByRole('dialog');
          await dialog.waitFor();
          await tab.keyboard.press('Escape');
          await dialog.waitFor({ state: 'hidden' });
          await create.and(tab.locator(':focus')).waitFor();
          await expectEmpty(kind);
        }
        phase = 'failed refresh ' + url;
        await reload(503, refresh);
        if (api === '/api/admin/audit/devices') {
          check(!await main.locator('[role=tab][aria-selected=true] .tab-trigger-count').count(),
            'Failed audit still displayed a zero count');
        }
        phase = 'retry ' + url;
        const retry = failure.getByRole('button', { name: /^(Retry|重试)$/ });
        await reload(200, await retry.count() ? retry : refresh, async () => {
          check(!await blank.count(), 'A failed empty snapshot reappeared during retry');
        });
        await expectEmpty(kind);

        if (Object.hasOwn(populated, api)) {
          const top = await firstRead(url, endpoint, populated[api]);
          await results.waitFor();
          const settled = (await main.locator('.page-frame-body').boundingBox()).y;
          check(Math.abs(top - settled) <= 1, 'Results shifted from ' + top + ' to ' + settled);
        }
        if (Object.hasOwn(populated, api) || ['jobs', 'approvals', 'history'].includes(kind)) {
          phase = 'search ' + url;
          const input = main.locator('.search-field').getByRole('searchbox').first();
          await input.fill('no-such-result');
          await expectEmpty('search');
          const reset = main.locator('.search-field-clear:visible, .empty-state button:visible');
          check(await reset.count() === 1, 'Multiple or missing keyword reset actions');
          await reload(200, refresh, async () => {
            check(await input.inputValue() === 'no-such-result', 'Refresh lost the active query');
          });
          await expectEmpty('search');
          await reset.press('Enter');
          if (Object.hasOwn(populated, api)) await results.waitFor();
          else await expectEmpty(kind);
          check(!await input.inputValue() && await input.evaluate(el => el === document.activeElement),
            'Keyword reset left the filter in place or lost keyboard focus');
        }
        if (Object.hasOwn(populated, api)) {
          phase = 'stale data ' + url;
          await reload(503, refresh);
          check(await results.isVisible() && await failure.locator('.last-read time').isVisible(),
            'A failed refresh lost the snapshot or its last read time');
        }
        phase = 'access denied ' + url;
        await reload(403, refresh);
        if (Object.hasOwn(populated, api)) check(!await results.count(), 'Denied snapshot remained accessible');
        check(!errors.length, errors.join('\n'));
        passed.push([locale, theme, width, url]);
      }

      for (const [path, selector] of [['settings', '#registration-title'], ['maintenance', '#maintenance-execution']]) {
        await firstRead('/admin/' + path, '/api/admin/' + path);
        const section = main.locator(selector);
        await section.waitFor();
        await reload(200, refresh, async () => check(await section.isVisible(), 'Refresh hid the current settings'));
        await fits();
        passed.push([locale, theme, width, path]);
      }
      phase = 'initial failure';
      api = '/api/tokens';
      status = 503;
      payload = empty[api];
      await tab.goto(origin + '/tokens');
      await failure.waitFor();
      check(!await blank.count() && !await loading.count(), 'First read failure mixed with empty/loading state');
      status = 200;
      await failure.getByRole('button', { name: /^(Retry|重试)$/ }).click();
      await expectEmpty('tokens');

      phase = 'fast response';
      api = '/api/devices';
      status = 200;
      payload = empty[api];
      await tab.goto(origin + '/devices');
      await expectEmpty('devices');
      check(!await tab.evaluate(() => window.paintedSkeleton), 'A fast response flashed a loading placeholder');
      check(!errors.length, errors.join('\n'));
    } catch (error) {
      throw new Error([locale, theme, width, phase, error.message, ...errors, await main.innerText()].join('\n'));
    } finally {
      gate?.resolve();
      await tab.close();
    }
  }
  return passed;
}
