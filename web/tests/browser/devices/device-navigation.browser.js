// Serve the console with Vite and run playwright-cli run-code --filename=tests/browser/devices/device-navigation.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const passed = [];
  for (const width of [1366, 390]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(6000);
    const errors = [];
    tab.on('pageerror', error => errors.push(error.message));
    const check = (ok, message) => { if (!ok) throw new Error(`${width} · ${message} · ${tab.url()}`); };
    const devices = Array.from({ length: 24 }, (_, i) => ({
      id: 'pc-' + String(i).padStart(2, '0'), generation: 'original-' + i, platform: 'linux',
      description: '主机 ' + i, workspace: '/home/user-' + i + '/', shell: '/bin/sh',
      canRead: true, canEdit: true, enabled: true, configStatus: 'applied',
      online: i !== 23, mcpVisible: i !== 22, redactionMode: 'off', offlineSince: null,
    }));
    const session = {
      authScope: 'a'.repeat(43), role: 'admin', userId: 'owner', username: 'owner', displayName: 'Owner',
      authMode: 'proxy_header', authMethod: 'proxy_header', pendingApprovalCount: 0, devices,
    };
    const grant = {
      id: 'grant-a', ownerUserId: 'owner', ownerDisplayName: 'Owner', issuedAt: '2026-03-01T00:00:00Z',
      lastUsedAt: '2026-03-02T00:00:00Z', expiresAt: '2030-01-01T00:00:00Z', absoluteExpiresAt: '2030-01-02T00:00:00Z',
      refreshable: true, scopeRevision: 'grant-1', deviceScope: { mode: 'all', devices: {} },
      client: { id: 'app-a', name: '关联客户端', static: true, authMethod: 'none', redirectUris: [], grantTypes: ['authorization_code'] },
    };
    const token = {
      id: 'pat-a', grantId: 'generation-one', name: '关联令牌', createdAt: grant.issuedAt, expired: false,
      ownerDisplayName: 'Owner', ownerUserId: 'owner', allowedTools: [], scopeRevision: 'r1', deviceScope: grant.deviceScope,
    };
    const tokens = [...Array.from({ length: 22 }, (_, i) => ({
      ...token, id: 'ci-' + i, grantId: 'ci-grant-' + i, name: '构建服务 ' + i,
    })), token];
    const defaults = { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
    let denied = false;
    let pending;
    const row = device => tab.locator('#device-' + device.id);
    const drawer = device => tab.getByRole('dialog', { name: device.id, exact: true });
    const search = tab.locator('.device-page').getByRole('searchbox', { name: '搜索设备' });
    const menu = device => row(device).locator('.device-more-btn');
    const name = device => row(device).locator('.device-identity-button');
    const cardConfig = device => row(device).locator('a.device-card-config-btn');
    const button = name => tab.getByRole('button', { name, exact: true });
    const back = tab.locator('.crumb-return');
    const list = tab.locator('[data-device-card]');
    const navDevices = tab.locator('a.nav-link[href="/devices"]:visible');
    const toggle = tab.locator('.device-filters-toggle');
    const filters = async () => { if (width === 390) await toggle.click(); };
    const path = async value => {
      try {
        await tab.waitForURL(origin + value);
      } catch (error) {
        throw new Error(`${width} · Expected ${value}, received ${tab.url()} · ${error.message}`);
      }
    };
    const focused = async locator => locator.and(tab.locator(':focus')).waitFor();
    const authToggle = device => drawer(device).locator('.device-auth-toggle');
    const authLinkPosition = async link => {
      await link.scrollIntoViewIfNeeded();
      await link.focus();
      return link.evaluate(el => el.closest('.side-drawer-body').scrollTop);
    };
    const verifyAuthReturn = async (device, link, top) => {
      await path('/devices?device=' + device.id);
      await focused(link);
      check(await authToggle(device).getAttribute('aria-expanded') === 'true', 'Access list closed after return');
      check(Math.abs(await drawer(device).locator('.side-drawer-body').evaluate(el => el.scrollTop) - top) <= 1,
        'Returning to an authorization lost the original drawer position');
    };
    const verifySingle = async (device, source) => {
      await path('/devices');
      await row(device).waitFor();
      const value = await search.inputValue();
      const count = await list.count();
      check(value === device.workspace && count === 1, `Unexpected selection for ${device.id}: ${value} (${count})`);
      check(!await tab.evaluate(() => JSON.stringify(history.state).includes('/home/')), 'Path stored in browser history');
      await focused(source);
    };
    const openPolicies = async device => {
      await menu(device).click();
      await tab.getByRole('link', { name: '工具策略', exact: true }).and(tab.locator('.menu-item')).click();
      await path('/policies?device=' + device.id);
      await tab.locator(`[data-policy-tool="read_file"][data-policy-scope="${device.id}"]`).waitFor();
      check(await back.getAttribute('aria-label') === '返回设备列表', 'Wrong policy origin');
    };
    try {
      await tab.setViewportSize({ width, height: width === 390 ? 844 : 768 });
      await tab.emulateMedia({ reducedMotion: 'reduce' });
      await tab.addInitScript(session => {
        localStorage.setItem('remote-mcp.locale', 'zh-CN');
        localStorage.setItem('remote-mcp.devices.view', 'cards');
        window.EventSource = class extends EventTarget {
          constructor() {
            super();
            window.tokenChanged = () => this.dispatchEvent(new MessageEvent('tokens', { data: '{}' }));
            queueMicrotask(() => this.dispatchEvent(new MessageEvent('ready', { data: JSON.stringify(session) })));
          }
          close() {}
        };
      }, session);
      await tab.route('**/api/**', async route => {
        const request = route.request();
        const { pathname } = new URL(request.url());
        if (request.method() !== 'GET') {
          errors.push(`${request.method()} ${pathname}`);
          return route.fulfill({ status: 405 });
        }
        if (pathname === '/api/session') return route.fulfill({ json: session });
        if (pathname === '/api/devices') {
          if (pending) await pending.promise;
          if (denied) return route.fulfill({ status: 403, json: { code: 'forbidden' } });
          return route.fulfill({ json: { devices, updatesConfigured: true } });
        }
        if (pathname === '/api/grants') return route.fulfill({ json: { grants: [grant], devices } });
        if (pathname === '/api/tokens') return route.fulfill({ json: { tokens, devices, toolGroups: [] } });
        if (pathname === '/api/admin/dashboard') return route.fulfill({ json: {
          sampledAt: new Date().toISOString(), processStartedAt: '2026-11-01T00:00:00Z', version: 'v1.0.0',
          paused: false, onlineDevices: 23, maxMemoryRatio: 0.4, activeCalls: 0, activeJobs: 0, orphanedJobs: 0,
          pendingSync: 0, pendingAsync: 0, pendingResults: 0, exceptionCalls: 0, tools: [], jobs: [],
        } });
        if (pathname === '/api/policies') {
          const scopes = [{ id: '*', name: '全局' }, ...devices.map(({ id, generation }) => ({ id, name: id, generation }))];
          return route.fulfill({ json: {
            approvalDefaults: defaults, approvalUpstream: { configured: false, model: '' }, scopes,
            groups: [{ id: 'files', name: '文件', tools: [{ name: 'read_file', cells: scopes.map(({ id: scope }) => ({
              scope, revision: 'r1', explicit: { mode: '', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
              inherited: { mode: 'allow', ...defaults }, effective: { mode: 'allow', ...defaults }, agentDisabled: false, agentAsk: false,
            })) }] }],
          } });
        }
        if (pathname.endsWith('/config')) {
          const deviceId = pathname.split('/')[3];
          return route.fulfill({ json: {
            deviceId, generation: devices.find(device => device.id === deviceId).generation, canRead: true, canEdit: false,
            online: true, status: 'applied', stateRevision: 1, desiredVersion: 1, appliedVersion: 1, reportedVersion: 1,
            managedState: 'ok', desired: null, reported: null, startupConfig: null, startupDiff: [], fallbacks: [],
            isolatedPaths: [], pendingChanges: [], localRestrictions: null,
          } });
        }
        return route.fulfill({ status: 404 });
      });
      const [a, b] = devices;
      const config = drawer(a).locator('.device-config-button');
      const crumb = name => tab.locator('.crumb-parent').getByRole('link', { name, exact: true });
      const versions = tab.locator('#version-device-list');
      const versionName = versions.getByRole('button', { name: a.id, exact: true });
      const configPath = '/devices/config/' + a.id;
      await tab.goto(origin + '/versions');
      await versionName.waitFor();
      await navDevices.click();
      await search.fill(a.workspace);
      for (const link of width === 390 ? [back] : [crumb('设备'), button('返回设备列表')]) {
        await cardConfig(a).click();
        await path(configPath);
        await link.click();
        await verifySingle(a, cardConfig(a));
        await tab.goBack();
        await path('/versions');
        await versionName.waitFor();
        await tab.goForward();
        await verifySingle(a, cardConfig(a));
      }
      await name(a).click();
      await config.click();
      await path(configPath);
      await button('返回 pc-00 详情').waitFor();
      await (width === 390 ? back : crumb('设备')).click();
      await path('/devices?device=' + a.id);
      await focused(config);
      await tab.goBack();
      await verifySingle(a, name(a));
      await tab.goBack();
      await path('/versions');
      await versionName.click();
      await config.click();
      await path(configPath);
      await button('返回版本管理 · pc-00').waitFor();
      await (width === 390 ? back : crumb('版本管理')).click();
      await path('/versions');
      await drawer(a).waitFor();
      await tab.goBack();
      await focused(versionName);
      check(!await drawer(a).count(), 'Version detail remained open after Back');

      // A direct link has no in-console source. Replace it so Back never reopens the configuration.
      await tab.goto(origin + configPath);
      await (width === 390 ? back : crumb('设备')).click();
      await path('/devices');
      await row(a).waitFor();
      check(await list.count() === devices.length, 'Direct config opened an unrelated filter');
      await tab.goBack();
      await path('/versions');
      await versionName.waitFor();

      await tab.goto(origin + '/devices');
      for (const [first, second] of [[a, b], [b, a]]) {
        await search.fill(first.workspace);
        await cardConfig(first).click();
        await path('/devices/config/' + first.id);
        await button('返回设备列表').click();
        await verifySingle(first, cardConfig(first));
        await search.fill(second.workspace);
        await openPolicies(second);
        await back.click();
        await verifySingle(second, menu(second));
      }
      await name(a).press('Enter');
      await path('/devices?device=' + a.id);
      const grantLink = drawer(a).getByRole('link', { name: /关联客户端/ });
      check(await authToggle(a).getAttribute('aria-expanded') === 'false', 'Access list started open');
      await authToggle(a).press('Enter');
      const grantTop = await authLinkPosition(grantLink);
      await grantLink.click();
      await path('/grants?grant=grant-a');
      await tab.getByRole('dialog', { name: /关联客户端/ }).locator('.side-drawer-close').click();
      await verifyAuthReturn(a, grantLink, grantTop);
      await tab.keyboard.press('Escape');
      await verifySingle(a, name(a));

      await name(a).click();
      const tokenLink = drawer(a).getByRole('link', { name: /关联令牌/ });
      check(await authToggle(a).getAttribute('aria-expanded') === 'false', 'A new drawer reused a previous disclosure');
      await authToggle(a).click();
      const tokenTop = await authLinkPosition(tokenLink);
      check(tokenTop > 0, 'Token was not below the initial drawer viewport');
      await tokenLink.click();
      await path('/tokens?token=pat-a');
      await tab.getByRole('dialog', { name: /关联令牌/ }).waitFor();
      check(await tab.evaluate(() => history.state.usr.tokenGrantId) === token.grantId, 'Lost associated token generation');
      await tab.goBack();
      await verifyAuthReturn(a, tokenLink, tokenTop);
      token.grantId = 'generation-two';
      token.name = '换代令牌';
      await tab.evaluate(() => window.tokenChanged());
      await drawer(a).getByRole('link', { name: /换代令牌/ }).waitFor();
      await Promise.all([tab.waitForRequest(origin + '/api/tokens'), tab.goForward()]);
      await path('/devices?device=' + a.id);
      await drawer(a).waitFor();
      check(!await tab.locator('.access-drawer-heading').count(), 'Forward opened the replacement token');
      await tab.locator('.toast-warning').filter({ hasText: '此访问令牌已轮换' }).locator('.toast-close').click();
      await button('编辑简介').click();
      const editor = drawer(a).getByRole('textbox', { name: /^选机简介/ });
      const leave = tab.getByRole('alertdialog');
      await editor.fill('未保存的简介');
      await tab.goBack();
      await leave.getByRole('button', { name: '取消' }).click();
      await path('/devices?device=' + a.id);
      check(await editor.inputValue() === '未保存的简介', 'Canceling Back lost the device draft');
      await drawer(a).locator('.side-drawer-close').click();
      await leave.getByRole('button', { name: '放弃修改' }).click();
      await verifySingle(a, name(a));

      await filters();
      await tab.locator('.device-sort-select').selectOption('idDesc');
      await tab.locator('.device-visibility-filter input').uncheck();
      await filters();
      await button('紧凑列表').click();
      await search.fill('/home/');
      const policy = width === 390 ? menu(a) : row(a).locator('.device-policy-link');
      await policy.scrollIntoViewIfNeeded();
      const scroll = tab.locator('.device-page [data-page-scroll]');
      const top = await scroll.evaluate(el => el.scrollTop);
      check(top > 0, 'Scroll fixture too short');
      if (width === 390) await openPolicies(a);
      else await policy.click();
      await path('/policies?device=' + a.id);
      pending = Promise.withResolvers();
      await Promise.all([tab.waitForRequest(origin + '/api/devices'), back.click()]);
      await tab.evaluate(() => new Promise(resolve => setTimeout(resolve, 300)));
      check(!await list.count(), 'Cached devices were actionable before the return check');
      pending.resolve();
      pending = null;
      await focused(policy);
      check(Math.abs(await scroll.evaluate(el => el.scrollTop) - top) < 2, 'Delayed list return lost scroll');
      check(await list.count() === 23 && await search.inputValue() === '/home/' &&
        await list.first().getAttribute('id') === 'device-pc-23', 'Compact view lost search, visibility or sorting');
      await search.fill(b.workspace);
      await openPolicies(b);
      b.generation = 'recreated';
      await back.click();
      await row(b).waitFor();
      check(!await row(b).locator(':focus').count(), 'Replacement device inherited focus');
      await search.fill(a.workspace);
      await openPolicies(a);
      devices.splice(0, 1);
      await back.click();
      await button('清空筛选').waitFor();
      check(!await list.count() && await search.inputValue() === a.workspace, 'Deleted device selected a different row');

      const dashboard = '/admin/dashboard?window=24h&mode=async';
      await tab.goto(origin + dashboard);
      await tab.getByRole('link', { name: /我的离线设备/ }).click();
      await path('/devices?status=offline');
      await filters();
      await button('在线').click();
      await path('/devices?status=online');
      await filters();
      await name(b).click();
      await drawer(b).locator('.side-drawer-close').click();
      await path('/devices?status=online');
      await focused(name(b));
      check(await back.getAttribute('aria-label') === '返回 仪表盘', 'Status or drawer lost dashboard origin');
      await back.click();
      await path(dashboard);
      const dashboardFilters = tab.locator('.dashboard-filters select');
      await dashboardFilters.first().waitFor({ state: 'attached' });
      check((await dashboardFilters.evaluateAll(selects => selects.map(el => el.value))).join() === '24h,async', 'Wrong dashboard scope');
      await navDevices.click();
      await path('/devices');
      check(!await back.count(), 'Sidebar kept an unrelated origin');

      await tab.goto(origin + '/versions');
      await tab.locator('#version-device-list').waitFor();
      await navDevices.click();
      await path('/devices');
      await row(b).waitFor();
      await search.fill(b.workspace);
      await name(b).click();
      await drawer(b).waitFor();
      await tab.goBack();
      await verifySingle(b, name(b));
      await tab.goForward();
      await drawer(b).waitFor();
      await drawer(b).locator('.side-drawer-close').click();
      await verifySingle(b, name(b));
      await name(b).click();
      await drawer(b).waitFor();
      await tab.keyboard.press('Escape');
      await verifySingle(b, name(b));
      await tab.goBack();
      await path('/versions');
      await tab.locator('#version-device-list').waitFor();
      await tab.goForward();
      await verifySingle(b, name(b));
      await tab.goForward();
      await drawer(b).waitFor();
      await authToggle(b).click();
      await drawer(b).getByRole('link', { name: /关联客户端/ }).click();
      await path('/grants?grant=grant-a');
      await tab.getByRole('dialog', { name: /关联客户端/ }).waitFor();
      denied = true;
      await tab.goBack();
      await path('/devices');
      await tab.locator('.device-page [role="alert"]').waitFor();
      check(!await list.count() && !await drawer(b).count(), 'Revoked device inventory was restored');
      denied = false;
      await tab.goto(origin + '/devices?device=' + b.id);
      await drawer(b).waitFor();
      await tab.keyboard.press('Escape');
      await path('/devices');
      await row(b).waitFor();
      check(!await drawer(b).count(), 'Direct-link dismissal reopened the drawer');
      check(!errors.length, errors.join('\n'));
      passed.push({ width, top });
    } finally {
      pending?.resolve();
      await tab.close();
    }
  }
  return passed;
}
