// Run against local Vite with playwright-cli run-code --filename=tests/browser/devices/device-list-states.browser.js.
async page => {
  const { origin } = new URL(page.url());
  const passed = [];
  for (const kind of ['devices', 'versions']) {
    const versions = kind === 'versions';
    for (const [width, locale, theme] of [
      [1366, 'en', 'light'], [390, 'zh-CN', 'light'], [375, 'en', 'light'], [320, 'en', 'dark'],
    ]) {
      const tab = await page.context().newPage();
      tab.setDefaultTimeout(6000);
      const label = [kind, width, locale, theme].join(' ');
      const text = (zh, en) => locale === 'zh-CN' ? zh : en;
      const check = (ok, message) => { if (!ok) throw new Error(label + ' · ' + message); };
      const errors = [];
      const frame = tab.locator(versions ? '.versions-page' : '.device-page');
      const refresh = frame.locator('.page-heading-actions button[aria-busy]');
      const search = frame.getByRole('searchbox');
      const alert = frame.getByRole('alert');
      const empties = frame.locator('[data-empty-kind]');
      const noMatches = frame.locator('[data-empty-kind=search]');
      const clear = frame.getByRole('button', { name: text('清空筛选', 'Clear filters'), exact: true });
      const loading = frame.locator('[data-loading-kind], .loading-toolbar');
      const selected = frame.locator('.version-selection');
      const row = id => frame.locator(versions ? '[data-device-key="' + id + ':one"]' : '#device-' + id);
      const idle = () => frame.locator('.page-frame-body[aria-busy=false]').waitFor({ state: 'attached' });
      const busy = () => frame.locator('.page-frame-body[aria-busy=true]').waitFor({ state: 'attached' });
      const fits = async () => {
        const overflow = await frame.locator('[data-page-scroll], [data-empty-kind], [data-page-controls], [data-loading-kind], .notice').evaluateAll(
          nodes => nodes.filter(el => el.scrollWidth > el.clientWidth + 1).map(el => el.className),
        );
        check(!overflow.length, 'Horizontal overflow in ' + overflow.join(', '));
      };
      const devices = ['alpha', 'beta'].map(id => ({
        id, generation: 'one', description: '', platform: 'linux', workspace: '/fixture', shell: '/bin/sh',
        enabled: true, online: id === 'alpha', mcpVisible: true, offlineSince: null, redactionMode: 'off',
        canRead: false, canEdit: false, hasContext: false, configStatus: 'applied',
        agent: { os: 'linux', arch: 'amd64', version: 'v1.0.0', variant: 'standard', canUpdate: true },
      }));
      const session = {
        authScope: 'a'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user',
        authMode: 'proxy_header', authMethod: 'proxy_header', pendingApprovalCount: 0, devices: [],
      };
      let inventory = [];
      let status = 200;
      let hold = Promise.withResolvers();
      const release = () => { hold.resolve(); hold = null; };
      try {
        tab.on('pageerror', error => errors.push(error.message));
        await tab.setViewportSize({ width, height: width === 320 ? 640 : 800 });
        await tab.emulateMedia({ reducedMotion: 'reduce' });
        await tab.addInitScript(({ locale, theme }) => {
          localStorage.setItem('remote-mcp.locale', locale);
          localStorage.setItem('remote-mcp.theme', theme);
          localStorage.setItem('remote-mcp.devices.view', 'cards');
          window.EventSource = class extends EventTarget { close() {} };
        }, { locale, theme });
        await tab.route('**/api/**', async route => {
          const request = route.request();
          const { pathname } = new URL(request.url());
          if (request.method() === 'GET') {
            if (pathname === '/api/session') return route.fulfill({ json: session });
            if (pathname === '/api/session/probe') return route.fulfill({ status: 204 });
            if (pathname === '/api/devices') {
              if (hold) await hold.promise;
              if (status !== 200) return route.fulfill({
                status, contentType: 'application/problem+json', json: { status, code: status === 403 ? 'forbidden' : 'unavailable' },
              });
              return route.fulfill({ json: { devices: inventory, updatesConfigured: inventory.length > 0 } });
            }
          }
          errors.push(request.method() + ' ' + pathname);
          return route.fulfill({ status: 405 });
        });
        await tab.goto(origin + '/' + kind);
        await busy();
        await frame.locator('[data-loading-kind=list][role=status]').waitFor();
        const body = frame.locator('.page-frame-body');
        const top = (await body.boundingBox()).y;
        check(await loading.count() === 2 && !await search.count() && !await empties.count(), 'Initial read exposed live controls or an empty result');
        check(await frame.locator('.page-heading-actions').evaluate(el => el.clientHeight <= 44), 'Heading actions wrapped');
        await fits();
        release();
        await frame.locator('[data-empty-kind=' + kind + '] h2').waitFor();
        check(!await search.count() && !await loading.count() && !await alert.count(), 'Empty inventory showed filters, a loader or an error');
        check(!await frame.locator('.page-meta time').count(), 'Empty inventory showed a refresh timestamp');
        await fits();
        if (!versions) {
          const create = frame.getByRole('button', { name: text('创建设备', 'New Device'), exact: true });
          check(await create.count() === 1, 'Missing or duplicate creation entry');
          await create.click();
          await tab.getByRole('dialog').getByRole('button', { name: text('取消', 'Cancel') }).click();
        }

        status = 503;
        await refresh.click();
        await alert.waitFor();
        await idle();
        check(!await empties.count() && !await alert.locator('time').count(), 'A failed empty snapshot looked current');
        hold = Promise.withResolvers();
        status = 200;
        inventory = devices;
        await refresh.click();
        await busy();
        check(!await empties.count() && !await loading.count(), 'An unverified retry restored a previous empty result');
        release();
        await row('alpha').waitFor();
        check(Math.abs((await body.boundingBox()).y - top) < 1, 'A loaded inventory shifted the first row');
        if (versions) await row('alpha').getByRole('checkbox').check();
        await search.fill('no-match');
        await noMatches.waitFor();
        check(!await noMatches.getByRole('button').count(), 'Keyword-only search duplicated the clear control');
        await fits();
        await search.press('Escape');
        await row('alpha').waitFor();
        if (width < 768) await frame.locator('.filter-toggle').click();
        if (versions) await frame.getByRole('combobox', { name: text('更新状态', 'Update status') }).selectOption('pending');
        else await frame.getByRole('button', { name: text('离线', 'Offline'), exact: true }).click();
        if (width < 768) await frame.locator('.filter-toggle').click();
        await search.fill('alpha');
        await noMatches.waitFor();
        check(await clear.count() === 1, 'A compound filter needs one reset');
        await fits();
        await clear.click();
        await row('beta').waitFor();
        await search.and(tab.locator(':placeholder-shown')).waitFor();
        check(await search.inputValue() === '' && !new URL(tab.url()).searchParams.has('status'), 'Reset did not clear active filters');
        if (versions) check(await row('alpha').getByRole('checkbox').isChecked(), 'Reset lost a hidden selection');

        await search.fill('bet');
        if (versions && width === 1366) {
          await tab.locator('a[href="/devices"]:visible').first().click();
          await tab.locator('#device-alpha').waitFor();
          hold = Promise.withResolvers();
          await tab.goBack();
          await frame.locator('[data-loading-kind=list]').waitFor();
          check(!await selected.count() && !await row('beta').count(), 'Navigation exposed the unverified selection');
          release();
          await selected.waitFor();
          check(await search.inputValue() === 'bet' && await row('beta').isVisible(), 'Return lost the filter or hidden selection');
        }
        status = 503;
        hold = Promise.withResolvers();
        await refresh.click();
        await busy();
        check(!await loading.count() && await row('beta').isVisible() && await search.inputValue() === 'bet', 'Refresh replaced the list or input');
        await search.press('End');
        await search.press('a');
        release();
        await alert.locator('time').waitFor();
        await idle();
        check(await search.inputValue() === 'beta' && await row('beta').isVisible(), 'Failed refresh lost the draft or snapshot');
        if (versions) check(await selected.isVisible(), 'Refresh lost a hidden selection');
        await fits();
        await search.fill('still-no-match');
        check(!await empties.count(), 'Failed refresh showed a misleading no-match result');
        await search.press('Escape');
        await row('alpha').waitFor();
        status = 403;
        await refresh.click();
        await row('alpha').waitFor({ state: 'detached' });
        await idle();
        check(await alert.isVisible() && !await alert.locator('time').count() && !await selected.count() &&
          !await search.count() && !await empties.count(), 'Revoked access retained data or an empty state');
        status = 200;
        await refresh.click();
        await row('alpha').waitFor();
        if (versions) check(!await row('alpha').getByRole('checkbox').isChecked(), 'A revoked selection was restored');
        check(!await alert.count() && !errors.length, errors.join(', ') || 'A successful retry retained the error');
        passed.push(label);
      } finally {
        hold?.resolve();
        await tab.close();
      }
    }
  }
  return passed;
}
