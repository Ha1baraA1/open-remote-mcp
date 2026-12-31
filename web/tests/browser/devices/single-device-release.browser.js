// Run against local Vite using playwright-cli run-code --filename=tests/browser/devices/single-device-release.browser.js.
async page => {
  const { origin, hash } = new URL(page.url());
  const results = [];
  const assert = (ok, message) => { if (!ok) throw new Error(message); };
  for (const locale of ['zh-CN', 'en']) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(5000);
    const zh = locale === 'zh-CN';
    const writes = [];
    const errors = [];
    tab.on('pageerror', error => errors.push(error.message));
    const device = {
      id: 'workstation', generation: 'instance-one', platform: 'linux', description: 'Test Agent',
      workspace: '/work', shell: '/bin/sh', enabled: true, online: true, mcpVisible: true, offlineSince: null,
      configStatus: 'applied', hasContext: false, canRead: true, canEdit: true, redactionMode: 'off',
      agent: { version: 'v1.2.3', os: 'linux', arch: 'amd64', variant: 'standard', canUpdate: true },
    };
    const session = {
      authScope: 's'.repeat(43), userId: 'owner', displayName: 'Owner', role: 'user',
      authMode: 'proxy_header', authMethod: 'proxy_header', devices: [device], pendingApprovalCount: 0,
    };
    let catalog = ['v1.4.0-rc.1', 'v1.3.1', 'v1.2.3', 'v1.1.0'].map(version => ({
      version, selectionId: 'release-' + version, publishedAt: '2026-11-04T12:00:00Z', prerelease: version.includes('-'),
    }));
    let source = 'https://release.example.test/';
    let conflict;
    let inventoryGate;
    const drawer = tab.getByRole('dialog', { name: device.id, exact: true });
    const update = drawer.getByRole('button', { name: zh ? /版本更新/ : /Update version/ });
    const modal = tab.locator('dialog[open]:has(.version-single-body)');
    const picker = modal.locator('select[name="version"]');
    const summary = modal.locator('.version-single-summary');
    const title = modal.getByRole('heading');
    const button = name => modal.getByRole('button', { name, exact: true });
    const review = button(zh ? '复核变更' : 'Review changes');
    const back = button(zh ? '返回选择' : 'Back');
    const cancel = button(zh ? '取消' : 'Cancel');
    const confirm = button(zh ? '确认切换' : 'Confirm switch');
    const clear = button(zh ? '清除目标版本 v1.3.1' : 'Clear target version v1.3.1');
    const checkFocus = locator => locator.and(tab.locator(':focus')).waitFor();
    const select = version => picker.selectOption('release-' + version);
    const unassigned = zh ? '未设置' : 'Not set';
    const downgrade = zh ? '降级' : 'Downgrade';
    const prerelease = zh ? '预发布' : 'Prerelease';
    const refresh = () => tab.evaluate(() => window.refreshDevice());
    const inspect = async (assigned, proposed, fromDetail = true) => {
      await title.waitFor();
      assert(!await modal.locator('table').count(), 'Single-device dialog reused a batch table');
      const picking = await picker.isVisible();
      const identity = picking && fromDetail ? modal.locator('.modal-header code') : title;
      if (picking && fromDetail) assert(await title.innerText() === (zh ? '版本更新' : 'Update version'),
        'Drawer repeated the device ID in its title');
      const rects = await identity.evaluate(el => {
        const range = document.createRange();
        const start = el.textContent.indexOf('workstation');
        if (start < 0) return 0;
        range.setStart(el.firstChild, start);
        range.setEnd(el.firstChild, start + 'workstation'.length);
        return range.getClientRects().length;
      });
      assert(rects === 1, 'Single-device identity is missing or broken across lines');
      const values = await summary.locator('dd').allTextContents();
      assert(values.join('|') === [device.agent.version, assigned, proposed].join('|'), 'Incorrect comparison: ' + values);
      const overflow = await modal.locator('.modal-header, .modal-body, .modal-footer, dl, dd, button').evaluateAll(nodes =>
        nodes.filter(el => el.scrollWidth > el.clientWidth + 1).map(el => el.className));
      assert(!overflow.length, 'Overflow in ' + overflow.join(', '));
      const footer = await modal.locator('footer').boundingBox();
      assert(footer.y + footer.height <= tab.viewportSize().height, 'Actions below the viewport');
    };
    try {
      await tab.addInitScript(({ locale, authScope }) => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', 'system');
        localStorage.setItem('remote-mcp.devices.view', 'cards');
        window.EventSource = class extends EventTarget {
          constructor() {
            super();
            const emit = (type, data) => this.dispatchEvent(new MessageEvent(type, { data: JSON.stringify(data) }));
            queueMicrotask(() => emit('ready', { authScope }));
            window.refreshDevice = () => emit('devices', { deviceId: 'workstation', kind: 'updated' });
          }
          close() {}
        };
      }, { locale, authScope: session.authScope });
      await tab.route('**/api/**', async route => {
        const req = route.request();
        const { pathname } = new URL(req.url());
        if (req.method() !== 'GET') {
          writes.push([req.method(), pathname, req.postDataJSON(), req.headers()['if-match']]);
          if (!conflict || pathname !== '/api/devices/workstation/update-target') return route.fulfill({ status: 405 });
          await conflict.promise;
          conflict = undefined;
          catalog = catalog.filter(item => item.version !== 'v1.1.0');
          return route.fulfill({
            status: 409, contentType: 'application/problem+json', json: { code: 'agent_release_selection_changed' },
          });
        }
        if (pathname === '/api/session') return route.fulfill({ json: session });
        if (pathname === '/api/devices') {
          if (inventoryGate) await inventoryGate.promise;
          return route.fulfill({ json: { devices: [device], updatesConfigured: true, releaseSourceUrl: source } });
        }
        if (pathname === '/api/devices/workstation/releases') return route.fulfill({ json: { versions: catalog } });
        if (pathname === '/api/grants') return route.fulfill({ json: { grants: [], devices: [device], mcpUrl: origin + '/mcp' } });
        if (pathname === '/api/tokens') return route.fulfill({ json: { tokens: [], devices: [device], toolGroups: [] } });
        return route.fulfill({ status: 404 });
      });

      for (const theme of ['light', 'dark']) for (const [width, height] of [[1366, 768], [390, 844], [320, 568]]) {
        const label = [locale, theme, width].join('-');
        await tab.setViewportSize({ width, height });
        await tab.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' });
        await tab.goto(origin + '/devices');
        await tab.locator(`html[data-theme="${theme}"]`).waitFor();
        await tab.locator('#device-workstation .device-identity-button').press('Enter');
        await update.click();
        await picker.waitFor();
        assert(await review.isDisabled(), 'Enabled review before selecting a release');
        await inspect(unassigned, zh ? '尚未选择' : 'Not selected');
        await select('v1.3.1');
        await inspect(unassigned, 'v1.3.1');
        if (hash === '#release-shots' && width === 320) await modal.screenshot({ path: '.playwright-cli/release-' + label + '-pick.png' });
        await select('v1.1.0');
        await summary.getByText(downgrade, { exact: true }).waitFor();
        await review.press('Enter');
        await checkFocus(cancel);
        await inspect(unassigned, 'v1.1.0');
        await summary.getByText(downgrade, { exact: true }).waitFor();
        if (hash === '#release-shots' && width === 320) await modal.screenshot({ path: '.playwright-cli/release-' + label + '-review.png' });
        await back.click();
        await checkFocus(picker);
        assert(await picker.inputValue() === 'release-v1.1.0', 'Back lost the selection');
        await select('v1.4.0-rc.1');
        await summary.getByText(prerelease, { exact: true }).waitFor();
        await review.click();
        await summary.getByText(prerelease, { exact: true }).waitFor();
        await tab.keyboard.press('Escape');
        await checkFocus(picker);
        assert(await picker.inputValue() === 'release-v1.4.0-rc.1', 'Escape lost the selection');
        await cancel.click();
        await modal.waitFor({ state: 'hidden' });
        await tab.waitForFunction(() => !history.state.usr?.deviceModal);
        await checkFocus(update);
        assert(!writes.length, 'Review, Back, Escape or Cancel changed a version');
        results.push(label);
      }

      await update.click();
      await select('v1.1.0');
      await review.click();
      await checkFocus(cancel);
      await tab.goBack();
      await checkFocus(picker);
      await tab.waitForFunction(() => history.state.usr?.deviceModal === true);
      assert(await picker.inputValue() === 'release-v1.1.0', 'Browser Back lost the version draft');
      assert(!await tab.evaluate(() => JSON.stringify(history.state).includes('release-v')),
        'Version draft persisted in history');
      await tab.goBack();
      await modal.waitFor({ state: 'hidden' });
      await checkFocus(update);
      await tab.waitForURL(origin + '/devices?device=workstation');
      await tab.goForward();
      await picker.waitFor();
      assert(!await picker.inputValue() && await review.isDisabled(), 'Forward replayed a version selection');
      await tab.keyboard.press('Escape');
      await checkFocus(update);
      await tab.waitForFunction(() => !history.state.usr?.deviceModal);

      device.online = false;
      device.targetVersion = 'v1.3.1';
      device.offlineSince = '2026-12-01T00:00:00Z';
      await refresh();
      await drawer.getByText(zh ? '离线' : 'Offline', { exact: true }).waitFor();
      await update.click();
      await select('v1.3.1');
      await summary.getByText(zh ? '已指定该版本。' : 'This version is already assigned.').waitFor();
      assert(await review.isDisabled(), 'Unchanged release can be reviewed');
      await select('v1.1.0');
      await inspect('v1.3.1', 'v1.1.0');
      await review.click();
      await summary.getByText(zh ? '重新连接后生效' : 'Takes effect on reconnect').waitFor();
      await back.click();
      await clear.click();
      await inspect('v1.3.1', zh ? '清除' : 'Remove target');
      await summary.getByText(zh ? /已安装的版本不会回退/ : /Installed versions stay in place/).waitFor();
      await back.click();
      await checkFocus(picker);
      assert(await picker.inputValue() === 'release-v1.1.0', 'Cancelling a clear lost the draft');
      await review.click();
      source += 'new/';
      await refresh();
      await modal.getByText(zh ? /设备或版本信息已变化/ : /Device or release information has changed/).waitFor();
      assert(await confirm.isDisabled(), 'Release source change did not block saving');
      await back.click();
      await picker.waitFor();
      await select('v1.1.0');
      await review.click();
      assert(!writes.length, 'Opening clear review or returning from a stale review submitted a version');
      conflict = Promise.withResolvers();
      await Promise.all([tab.waitForRequest(origin + '/api/devices/workstation/update-target'), confirm.click()]);
      await tab.keyboard.press('Escape');
      await tab.goBack();
      await tab.waitForFunction(() => history.state.usr?.deviceModal === true);
      assert(await modal.isVisible() && await cancel.isDisabled() && await back.isDisabled(),
        'A dialog was dismissed or became interactive during submission');
      conflict.resolve();
      await modal.getByText(zh ? /发布源或构建已变更/ : /The release source or build changed/).waitFor();
      await checkFocus(picker);
      assert(!await picker.inputValue() && await review.isDisabled(), 'A catalog conflict retained a submittable version');
      assert(writes.length === 1 && writes[0][0] === 'PUT' && writes[0][2].version === 'v1.1.0'
        && writes[0][2].selectionId === 'release-v1.1.0' && writes[0][3] === '"instance-one"', 'Incorrect release submission');
      await cancel.click();
      await checkFocus(update);
      await tab.goto(origin + '/versions');
      const switchButton = tab.getByRole('button', { name: zh ? '切换版本' : 'Switch version', exact: true });
      await switchButton.click();
      await select('v1.4.0-rc.1');
      await inspect('v1.3.1', 'v1.4.0-rc.1', false);
      await review.click();
      await checkFocus(cancel);
      await tab.goBack();
      await checkFocus(picker);
      await tab.waitForFunction(() => history.state.usr?.deviceModal === true);
      await review.click();
      inventoryGate = Promise.withResolvers();
      await Promise.all([tab.waitForRequest(origin + '/api/devices'), confirm.click()]);
      await tab.goBack();
      await modal.waitFor({ state: 'hidden' });
      const completed = tab.waitForResponse(origin + '/api/devices');
      inventoryGate.resolve();
      inventoryGate = undefined;
      await completed;
      await checkFocus(switchButton);
      await tab.goForward();
      await picker.waitFor();
      assert(!await picker.inputValue() && await review.isDisabled(), 'Forward restored a pending switch');
      await cancel.click();
      await checkFocus(switchButton);
      assert(writes.length === 1, 'Leaving during the inventory check submitted a version change');
      assert(!errors.length, errors.join('\n'));
    } catch (error) {
      throw new Error(locale + ': ' + error.message + '\n' + await tab.locator('body').innerText() + '\n' + errors.join('\n'));
    } finally {
      conflict?.resolve();
      inventoryGate?.resolve();
      await tab.close();
    }
  }
  return results;
}
