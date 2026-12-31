// Serve the console with Vite and run playwright-cli run-code --filename=tests/browser/devices/devices.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const results = [];
  for (const theme of ['light', 'dark']) {
    for (const width of [1366, 390]) {
      const tab = await page.context().newPage();
      tab.setDefaultTimeout(5000);
      const check = (ok, message) => {
        if (!ok) throw new Error(`${theme} ${width} · ${message}`);
      };
      const errors = [];
      const devices = Array.from({ length: 21 }, (_, i) => ({
        id: 'pc-' + String(i).padStart(2, '0'), generation: 'first', platform: 'linux',
        description: '构建环境 ' + i, workspace: '/srv/user-' + i, shell: '/bin/sh',
        canRead: true, canEdit: true, enabled: true, configStatus: 'applied',
        online: i !== 20, mcpVisible: i !== 19, redactionMode: 'off', offlineSince: null,
      }));
      const session = {
        authScope: 'a'.repeat(43), role: 'user', userId: 'owner', username: 'owner', displayName: 'Owner',
        authMode: 'proxy_header', authMethod: 'proxy_header', pendingApprovalCount: 0, devices,
      };
      const context = { instructions: 'Baseline', maxBytes: 64, recommendedChars: 32, updatedAt: '2026-01-01T12:00:00Z' };
      const save = Promise.withResolvers();
      const report = Promise.withResolvers();
      const writes = [];
      tab.on('pageerror', error => errors.push(error.message));
      try {
        await tab.setViewportSize({ width, height: width === 390 ? 844 : 768 });
        await tab.emulateMedia({ reducedMotion: 'reduce' });
        await tab.addInitScript(theme => {
          localStorage.setItem('remote-mcp.theme', theme);
          localStorage.setItem('remote-mcp.devices.view', 'cards');
          localStorage.setItem('remote-mcp.locale', 'zh-CN');
          window.EventSource = class extends EventTarget { close() {} };
        }, theme);
        await tab.route('**/api/**', async route => {
          const request = route.request();
          const path = new URL(request.url()).pathname;
          if (request.method() !== 'GET') {
            writes.push(path);
            if (path !== '/api/context' || request.method() !== 'PUT') return route.fulfill({ status: 405 });
            await save.promise;
            context.instructions = request.postDataJSON().instructions;
          }
          if (path === '/api/session') return route.fulfill({ json: session });
          if (path === '/api/devices') return route.fulfill({ json: { devices, updatesConfigured: true } });
          if (path === '/api/context') return route.fulfill({ json: context });
          if (path === '/api/grants') return route.fulfill({ json: { grants: [] } });
          if (path === '/api/tokens') return route.fulfill({ json: { tokens: [] } });
          if (path.endsWith('/config')) {
            await report.promise;
            return route.fulfill({ json: {
              deviceId: path.split('/')[3], generation: 'first', canRead: true, canEdit: false,
              online: true, status: 'applied', stateRevision: 1, desiredVersion: 1, appliedVersion: 1,
              reportedVersion: 1, managedState: 'ok', desired: null, reported: null, startupConfig: null,
              startupDiff: [], fallbacks: [], isolatedPaths: [], pendingChanges: [], localRestrictions: null,
            } });
          }
          return route.fulfill({ status: 404 });
        });
        await tab.goto(origin + '/devices');
        const search = tab.getByRole('searchbox', { name: '搜索设备' });
        const sort = tab.getByRole('combobox', { name: '设备排序' });
        const toggle = tab.locator('.device-filters-toggle');
        const hidden = tab.getByRole('checkbox', { name: /显示默认隐藏设备/ });
        const button = name => tab.getByRole('button', { name, exact: true });
        const heading = tab.locator('.device-config h1:focus');
        const rows = tab.locator('[data-device-card]');
        const ids = () => rows.evaluateAll(elements => elements.map(el => el.id));
        const geometry = () => tab.evaluate(() => {
          const selectors = ['.device-controls input[type="search"]', '.device-controls .view-toggle', '#device-inventory'];
          return selectors.flatMap(selector => {
            const { x, y, width } = document.querySelector(selector).getBoundingClientRect();
            return [x, y, width];
          }).join(',');
        });
        await rows.first().waitFor();
        check(await tab.locator('html').getAttribute('data-theme') === theme, 'Wrong theme');
        if (width === 390) await toggle.click();
        check(await tab.locator('.device-controls').evaluate(el =>
          el.scrollWidth <= el.clientWidth && document.documentElement.scrollWidth <= innerWidth), 'Device controls overflowed the viewport');
        const baseline = await geometry();
        const status = tab.getByRole('group', { name: '按状态筛选设备' });
        for (const [label, count] of [['离线', 1], ['已禁用', 0], ['在线', 20], ['全部', 21]]) {
          await status.getByRole('button', { name: label }).click();
          await tab.waitForFunction(count => document.querySelectorAll('[data-device-card]').length === count, count);
          check(await geometry() === baseline, 'Status changed the toolbar or result origin');
          check(await tab.locator('.device-match-count').textContent() === '匹配 ' + count + ' 台', 'Wrong match count');
          check((await tab.locator('.device-page-heading').innerText()).includes('20/21 台在线'), 'Filter changed the inventory summary');
        }
        await sort.selectOption('idAsc');
        const ascending = await ids();
        await sort.selectOption('idDesc');
        check((await ids()).join() === ascending.reverse().join(), 'ID orders were not inverses');
        await hidden.uncheck();
        if (width === 390) {
          await toggle.click();
          check(/默认可见\s*20/.test(await toggle.textContent()), 'Collapsed visibility filter lost its label or count');
          await toggle.click();
        }
        await status.getByRole('button', { name: '在线' }).click();
        await tab.waitForFunction(() => document.querySelectorAll('[data-device-card]').length === 19);
        check(await tab.locator('.device-match-count').textContent() === '匹配 19 台', 'Default-hidden filter did not intersect with status');
        const excluded = tab.locator('.device-hidden-count');
        check(await excluded.isVisible() && (await excluded.innerText()).startsWith('−1'), 'Missing exclusion count');
        await search.fill('/srv/user-18');
        await search.press('Escape');
        const cleared = await geometry();
        check(cleared === baseline, `Clearing a path shifted the list from ${baseline} to ${cleared}`);
        await search.fill('/srv/user-18');
        const card = tab.locator('#device-pc-18');
        await card.getByText('/srv/user-18').waitFor();
        check(await rows.count() === 1 && !tab.url().includes('user-18'), 'Path search leaked or failed');
        check(await excluded.isHidden(), 'Exclusions counted devices outside the path filter');
        if (width === 390) await toggle.click();
        await card.locator('.copy-inline').click();
        check(!await tab.getByRole('dialog').count(), 'Copy opened the drawer');
        await card.locator('a.device-card-config-btn').press('Enter');
        await heading.waitFor();
        const backToList = button('返回设备列表');
        await backToList.focus();
        report.resolve();
        await tab.getByRole('tab', { name: '生效配置' }).waitFor();
        check(await backToList.evaluate(el => el === document.activeElement), 'Late configuration read stole focus');
        await backToList.click();
        await card.waitFor();
        await card.locator('a.device-card-config-btn:focus').waitFor();
        check(await search.inputValue() === '/srv/user-18' && await rows.count() === 1, 'List return lost the path search');
        if (width === 390) await toggle.click();
        check(await sort.inputValue() === 'idDesc' && !await hidden.isChecked(), 'List return lost sort or visibility');
        await search.clear();
        if (width === 390) await toggle.click();
        const cardsGeometry = await geometry();
        await button('紧凑列表').click();
        check(await geometry() === cardsGeometry, 'Switching views shifted the toolbar or list');
        const last = tab.locator('#device-pc-00');
        const scroll = tab.locator('.device-page [data-page-scroll]');
        await last.locator('.device-config-button').scrollIntoViewIfNeeded();
        const before = await scroll.evaluate(el => el.scrollTop);
        check(before > 0, 'Missing scroll fixture');
        await last.getByRole('link', { name: '查看 pc-00 的配置', exact: true }).press('Enter');
        await tab.getByRole('tab', { name: '生效配置' }).waitFor();
        await heading.waitFor();
        await tab.evaluate(() => localStorage.setItem('remote-mcp.devices.view', 'cards'));
        await tab.goBack();
        await last.locator('a.device-config-button:focus').waitFor();
        check(Math.abs(await scroll.evaluate(el => el.scrollTop) - before) < 2, 'Browser Back lost scroll position');
        check(await button('紧凑列表').getAttribute('aria-pressed') === 'true', 'Browser Back lost compact view');
        await last.locator('.device-more-btn').click();
        await tab.locator('.menu-popover a[href="/devices/config/pc-00"]').press('Enter');
        await tab.getByRole('tab', { name: '生效配置' }).waitFor();
        await heading.waitFor();
        await backToList.click();
        await last.locator('.device-more-btn:focus').waitFor();
        await last.locator('.device-identity-button').press('Enter');
        const detail = tab.getByRole('dialog', { name: 'pc-00' });
        await detail.locator('.device-config-button').click();
        await tab.getByRole('tab', { name: '生效配置' }).waitFor();
        await heading.waitFor();
        await button('返回 pc-00 详情').click();
        await detail.locator('a.device-config-button:focus').waitFor();
        await tab.keyboard.press('Escape');
        await detail.waitFor({ state: 'hidden' });
        await search.fill('/srv/user-18');
        await card.locator('.device-config-button').click();
        await button('返回设备列表').waitFor();
        devices[18].online = false;
        await button('返回设备列表').click();
        await button('清空筛选').waitFor();
        check(await rows.count() === 0 && await search.inputValue() === '/srv/user-18' &&
          new URL(tab.url()).searchParams.get('status') === 'online', 'List return lost filters after a device went offline');
        await button('清空筛选').click();
        await tab.waitForFunction(() => document.querySelectorAll('[data-device-card]').length === 21);
        await last.locator('.device-identity-button').click();
        await detail.locator('.device-config-button').click();
        await button('返回 pc-00 详情').waitFor();
        devices[0].generation = 'replacement';
        await button('返回 pc-00 详情').click();
        await tab.waitForURL(origin + '/devices');
        await last.waitFor();
        check(!await detail.count(), 'Returning to a recreated ID restored the old drawer');
        await tab.locator('.device-global-context-btn').click();
        const editor = tab.getByRole('dialog', { name: '全局上下文' });
        const textarea = editor.getByRole('textbox');
        await textarea.waitFor();
        check((await editor.innerText()).includes('请勿填写密钥或凭据'), 'No disclosure warning');
        check(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(await editor.locator('time').innerText()), 'Update time was not an exact timestamp');
        check(await button('保存').isDisabled(), 'Save enabled without changes');
        await textarea.fill('中'.repeat(22));
        check(await button('保存').isDisabled() && await editor.getByRole('alert').isVisible(), 'UTF-8 limit ignored');
        await textarea.fill('Edited');
        for (const control of [textarea, editor.getByRole('button', { name: '取消' })]) {
          const accepted = await control.evaluate(el => ['s', 'Enter'].every(key =>
            ['ctrlKey', 'metaKey'].every(modifier => el.dispatchEvent(new KeyboardEvent('keydown', {
              key, [modifier]: true, bubbles: true, cancelable: true,
            })))));
          check(accepted && writes.length === 0, 'Global context overrides browser keyboard shortcuts');
        }
        await tab.keyboard.press('Escape');
        await tab.getByRole('alertdialog').getByRole('button', { name: '取消' }).click();
        check(await textarea.inputValue() === 'Edited', 'Cancel discarded the draft');
        await button('保存').click();
        await editor.getByRole('button', { name: /正在保存/, disabled: true }).waitFor();
        save.resolve();
        await tab.getByText('上下文已保存。', { exact: true }).first().waitFor();
        check(context.instructions === 'Edited' && writes.join() === '/api/context', 'Unexpected write');
        await tab.goto(origin + '/versions');
        await button('pc-00').click();
        await detail.locator('.device-config-button').click();
        await button('返回版本管理 · pc-00').waitFor();
        check(await tab.locator('.crumb-return').count() === 1 && !await tab.locator('.config-back').count(),
          'Versions opened a second back action');
        await button('返回版本管理 · pc-00').click();
        await button('pc-00').waitFor();
        check(!errors.length, errors.join('\n'));
        results.push({ theme, width, baseline, scrollTop: before });
      } finally {
        save.resolve();
        await tab.close();
      }
    }
  }
  return results;
}
