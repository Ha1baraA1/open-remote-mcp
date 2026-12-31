// Serve the console with Vite and run playwright-cli run-code --filename=tests/browser/devices/versions-navigation.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const passed = [];
  for (const width of [1366, 390]) {
    const mobile = width === 390;
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(5000);
    const errors = [];
    const check = (value, message) => { if (!value) throw new Error(message); };
    tab.on('pageerror', error => errors.push(error.message));
    const devices = Array.from({ length: 24 }, (_, index) => {
      const id = 'host-' + String(index).padStart(2, '0');
      const platform = index === 0 ? 'windows' : 'linux';
      return {
        id, generation: 'original-' + index, description: id, platform, workspace: '/home/' + id,
        shell: '/bin/sh', enabled: true, online: true, mcpVisible: true, redactionMode: 'off',
        offlineSince: null, canRead: true, canEdit: true, configStatus: 'applied',
        agent: { version: 'v1.0.0', os: platform, arch: 'amd64', variant: 'standard', canUpdate: true },
      };
    });
    const outside = devices[0];
    const current = devices.at(-1);
    const session = {
      authScope: 'a'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user',
      authMode: 'proxy_header', authMethod: 'proxy_header', devices, pendingApprovalCount: 0, sudoUntil: null,
    };
    const button = name => tab.getByRole('button', { name, exact: true });
    const dialog = tab.getByRole('dialog', { name: current.id, exact: true });
    const config = dialog.locator('.device-config-button');
    const back = button('Back to Versions · ' + current.id);
    const crumb = tab.locator('.crumb-trail').getByRole('link', { name: 'Versions', exact: true });
    const table = tab.getByRole('table', { name: 'Device versions' });
    const checkbox = item => table.getByRole('checkbox', { name: 'Select device ' + item.id, exact: true });
    const name = table.getByRole('button', { name: current.id, exact: true });
    const search = tab.getByRole('searchbox', { name: 'Search device ID' });
    const platform = tab.getByRole('combobox', { name: 'Platform' });
    const selected = tab.locator('.version-selection');
    const focused = locator => locator.and(tab.locator(':focus')).waitFor();
    const position = () => tab.locator('[data-page-scroll]').evaluate(element => element.scrollTop);
    const fromPolicy = async () => {
      await tab.goto(origin + '/policies');
      if (mobile) await button('More').click();
      await tab.locator('a.nav-link[href="/versions"]:visible').click();
      await checkbox(outside).check();
      if (mobile) await button('Filters').click();
      await platform.selectOption('Linux');
      await checkbox(current).check();
    };
    const verifyList = async query => {
      await dialog.waitFor({ state: 'hidden' });
      await focused(name);
      check(tab.url() === origin + '/versions', 'Wrong parent entry');
      check(await platform.inputValue() === 'Linux' && await search.inputValue() === query, 'Lost filters');
      check(await table.locator('tbody tr').count() === (query ? 1 : 23), 'Wrong filtered list');
      check(await checkbox(current).isChecked(), 'Lost selected row');
      await selected.getByText('1 outside filter').waitFor();
    };
    let pending;
    let denied = false;
    const delayedReturn = async action => {
      pending = Promise.withResolvers();
      const started = tab.waitForRequest(origin + '/api/devices');
      await action();
      await started;
      await tab.evaluate(async () => {
        for (let i = 0; i < 12; i++) await new Promise(requestAnimationFrame);
      });
      check(!await selected.count() && !await dialog.count(), 'Restored a selection before inventory verification');
      pending.resolve();
      pending = null;
    };
    try {
      await tab.setViewportSize({ width, height: mobile ? 844 : 768 });
      await tab.emulateMedia({ colorScheme: mobile ? 'dark' : 'light', reducedMotion: 'reduce' });
      await tab.addInitScript(() => {
        localStorage.setItem('remote-mcp.locale', 'en');
        localStorage.setItem('remote-mcp.theme', 'system');
        window.EventSource = class extends EventTarget { close() {} };
      });
      await tab.route('**/api/**', async route => {
        const request = route.request();
        const { pathname } = new URL(request.url());
        if (pathname === '/api/updates/compatible-versions' && request.method() === 'POST') {
          return route.fulfill({ json: { versions: [{
            version: 'v2.0.0', selectionId: 'release-2', publishedAt: '2026-01-01T00:00:00Z', prerelease: false,
          }] } });
        }
        if (request.method() !== 'GET') errors.push(request.method() + ' ' + pathname);
        if (pathname === '/api/session') return route.fulfill({ json: session });
        if (pathname === '/api/devices') {
          if (pending) await pending.promise;
          if (denied) return route.fulfill({ status: 403, json: { code: 'forbidden' } });
          return route.fulfill({ json: { devices, updatesConfigured: true, releaseSourceUrl: 'https://releases.example.test/' } });
        }
        if (pathname === '/api/grants') return route.fulfill({ json: { grants: [] } });
        if (pathname === '/api/tokens') return route.fulfill({ json: { tokens: [] } });
        if (pathname === '/api/policies') return route.fulfill({ json: {
          scopes: [{ id: '*', name: 'Default' }], groups: [], approvalUpstream: { configured: false, model: '' },
          approvalDefaults: { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 },
        } });
        if (pathname === '/api/devices/' + current.id + '/config') return route.fulfill({ json: {
          deviceId: current.id, generation: current.generation, online: true, status: 'applied', stateRevision: 1,
          desiredVersion: 1, appliedVersion: 1, reportedVersion: 1, managedState: 'ok', canRead: true, canEdit: false,
          desired: null, reported: null, startupConfig: null, startupDiff: [], fallbacks: [], isolatedPaths: [],
          pendingChanges: [], localRestrictions: null,
        } });
        return route.fulfill({ status: 404 });
      });

      await fromPolicy();
      await name.focus();
      const top = await position();
      check(top > 0, 'Expected a scrolled list');
      await name.press('Enter');
      await dialog.waitFor();
      await tab.goBack();
      await verifyList('');
      check(Math.abs(await position() - top) < 2, 'Lost list position on Back');
      for (const how of ['Escape', 'Dismiss']) {
        await delayedReturn(() => tab.goForward());
        await dialog.waitFor();
        check(Math.abs(await position() - top) < 2, 'Lost list position on Forward');
        if (how === 'Escape') await tab.keyboard.press(how);
        else await button(how).click();
        await verifyList('');
        check(Math.abs(await position() - top) < 2, 'Lost list position on ' + how);
      }
      devices.pop();
      await delayedReturn(() => tab.goForward());
      await tab.waitForFunction(() => !history.state.usr?.versionDevice);
      await selected.getByText('1 outside filter').waitFor();
      check(!await dialog.count() && !await name.count() && await platform.inputValue() === 'Linux',
        'Deleted device was restored on Forward');
      await tab.goBack();
      await tab.waitForURL(origin + '/policies');
      devices.push(current);

      await fromPolicy();
      const scrolled = await position();
      await name.click();
      await config.click();
      await delayedReturn(() => back.click());
      await focused(config);
      check(Math.abs(await position() - scrolled) < 2, 'Lost position on return from configuration');
      await tab.goBack();
      await verifyList('');
      const query = current.id.toUpperCase();
      await search.fill(query);
      for (const returnControl of mobile ? [back] : [back, crumb]) {
        await name.click();
        await dialog.waitFor();
        const state = await tab.evaluate(() => JSON.stringify(history.state));
        check(!state.includes(query) && !state.includes(outside.id) && !state.includes('selection'), 'Private list state in history');
        await config.click();
        await tab.waitForURL(origin + '/devices/config/' + current.id);
        await returnControl.click();
        await focused(config);
        await tab.goBack();
        await verifyList(query);
      }

      await name.click();
      await config.click();
      await back.waitFor();
      current.agent.canUpdate = false;
      await delayedReturn(() => back.click());
      await focused(config);
      await tab.keyboard.press('Escape');
      await focused(name);
      check(await checkbox(current).isDisabled() && !await checkbox(current).isChecked(), 'Ineligible selection survived');
      await selected.click();
      await tab.getByRole('dialog').getByText(outside.id, { exact: true }).waitFor();
      await button('Back to list').click();
      await name.click();
      await config.click();
      await back.waitFor();
      current.generation = 'replacement';
      current.agent.canUpdate = true;
      outside.enabled = false;
      await back.click();
      await name.waitFor();
      check(!await dialog.count() && !await selected.count() && !await checkbox(current).isChecked(),
        'Replacement detail or invalid selection survived');
      check(await search.inputValue() === query && await platform.inputValue() === 'Linux', 'Lost filters after replacement');
      await tab.goBack();
      await tab.waitForURL(origin + '/policies');

      outside.enabled = true;
      await fromPolicy();
      await name.click();
      await config.click();
      await back.waitFor();
      denied = true;
      await back.click();
      await tab.waitForURL(origin + '/versions');
      await tab.waitForFunction(() => !history.state.usr?.versionDevice);
      await tab.locator('.versions-page [role="alert"]').waitFor();
      check(!await dialog.count() && !await table.count() && !await selected.count(), 'Revoked inventory survived');
      denied = false;
      await button('Refresh').click();
      await name.waitFor();
      check(!await dialog.count() && !await selected.count() && !await checkbox(current).isChecked(),
        'Refresh resurrected a revoked selection');
      await checkbox(current).check();
      await button('Set target…').click();
      await tab.locator('select[name="version"]').selectOption('release-2');
      await button('Review changes').click();
      pending = Promise.withResolvers();
      const checking = tab.waitForRequest(origin + '/api/devices');
      await button('Confirm switch').click();
      await checking;
      await tab.goBack();
      await tab.getByRole('dialog').waitFor({ state: 'hidden' });
      check(tab.url() === origin + '/versions' && await checkbox(current).isChecked(),
        'Back from inventory verification skipped the selected devices');
      await tab.goBack();
      await tab.waitForURL(origin + '/policies');
      pending.resolve();
      pending = null;
      await tab.goForward();
      await checkbox(current).waitFor();
      check(await checkbox(current).isChecked() && !await tab.getByRole('dialog').count(),
        'Back/Forward restored a confirmation or lost the eligible selection');
      check(!errors.length, errors.join('\n'));
      passed.push(width);
    } catch (error) {
      throw new Error(`${width} · ${tab.url()} · ${error.message}\n${errors.join('\n')}\n${await tab.locator('body').innerText()}`);
    } finally {
      pending?.resolve();
      await tab.close();
    }
  }
  return { passed };
}
