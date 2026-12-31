// Use playwright-cli run-code --filename=tests/browser/devices/device-delete.browser.js against local Vite.
async page => {
  const { origin } = new URL(page.url());
  const passed = [];
  const id = 'workstation-' + 'x'.repeat(20);
  for (const [width, locale, theme, authMode] of [
    [1366, 'en', 'light', 'proxy_header'], [320, 'zh-CN', 'dark', 'builtin'],
    [390, 'zh-CN', 'light', 'proxy_header'], [320, 'en', 'dark', 'builtin'],
    [1656, 'zh-CN', 'dark', 'builtin'],
  ]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(6000);
    const label = [width, locale, theme, authMode].join(' ');
    const proxy = authMode === 'proxy_header';
    const text = (zh, en) => locale === 'zh-CN' ? zh : en;
    const check = (ok, message) => { if (!ok) throw new Error(label + ' · ' + message); };
    const errors = [];
    const deletes = [];
    let verifications = 0;
    let response = 'unexpected';
    let listStatus = 200;
    let hold;
    const main = {
      id, generation: 'original', description: 'Shared name', platform: 'linux', workspace: '/fixture',
      shell: '/bin/sh', enabled: true, online: true, mcpVisible: true, redactionMode: 'off',
      offlineSince: null, hasContext: false, canRead: false, canEdit: false,
    };
    const devices = [main, { ...main, id: 'second', generation: '' }];
    const session = {
      authScope: 'a'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user',
      authMode, authMethod: proxy ? authMode : 'password', devices, pendingApprovalCount: 0,
      sudoUntil: width === 1656 ? new Date(Date.now() + 600_000).toISOString() : null,
    };
    const row = tab.locator('#device-' + id);
    const menu = row.locator('.device-more-btn');
    const popup = tab.locator('.menu-popover');
    const drawer = tab.getByRole('dialog', { name: id, exact: true });
    const prompt = tab.getByRole('alertdialog');
    const button = (scope, name) => scope.getByRole('button', { name, exact: true });
    const opener = scope => button(scope, text('删除', 'Delete'));
    const cancel = button(prompt, text('取消', 'Cancel'));
    const confirm = button(prompt, text('删除设备', 'Delete device'));
    const input = prompt.getByRole('textbox', { name: text('输入设备 ID', 'Enter the device ID') });
    const reauth = tab.getByRole('dialog', { name: text('重新验证身份', 'Verify your identity') });
    const focused = locator => locator.and(tab.locator(':focus')).waitFor();
    const refresh = () => tab.evaluate(() => window.deviceChanged());
    const inspect = async () => {
      await focused(cancel);
      check(await confirm.isDisabled() && await input.inputValue() === '', 'Confirmation inherited input or focus');
      const target = prompt.locator('code');
      check(await target.textContent() === id && await target.evaluate(node => getComputedStyle(node).userSelect !== 'none'),
        'Missing or unselectable target');
      const content = await prompt.innerText();
      check(content.includes(text('设备级工具覆盖策略', 'tool policy overrides')) &&
        content.includes(text('设备令牌会失效', 'token will be invalidated')), 'Missing deletion impact');
      check(await prompt.evaluate(node => [node, ...node.querySelectorAll('.modal-body, .modal-footer, code, input')].every(el =>
        el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1)), 'Clipped deletion prompt');
      return content;
    };
    const open = async () => {
      await menu.click();
      await opener(popup).press('Enter');
      return inspect();
    };
    const openFromDrawer = async () => {
      await row.locator('.device-identity-button').press('Enter');
      await drawer.locator('.device-detail-lifecycle summary').press('Enter');
      await opener(drawer).press('Enter');
      return inspect();
    };
    const accept = async (mode, openPrompt = open) => {
      response = mode;
      await openPrompt();
      await input.fill(id);
      await confirm.click();
      await prompt.waitFor({ state: 'hidden' });
    };
    const verify = async () => {
      await reauth.locator('input[type=password]').fill('fixture-only');
      await button(reauth, text('验证', 'Verify')).click();
      await reauth.waitFor({ state: 'hidden' });
    };
    const notice = async message => {
      const toast = tab.locator('.toast').filter({ hasText: message });
      await toast.locator('.toast-close').click();
    };
    try {
      tab.on('pageerror', error => errors.push(error.message));
      await tab.setViewportSize({ width, height: width === 320 ? 640 : 844 });
      await tab.emulateMedia({ reducedMotion: 'reduce' });
      await tab.addInitScript(({ locale, theme, scope, id }) => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', theme);
        localStorage.setItem('remote-mcp.devices.view', 'cards');
        window.EventSource = class extends EventTarget {
          constructor() {
            super();
            const send = (name, data) => this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(data) }));
            window.deviceChanged = () => send('devices', { deviceId: id, kind: 'updated' });
            queueMicrotask(() => send('ready', { authScope: sessionStorage.getItem('fixture-account') || scope }));
          }
          close() {}
        };
      }, { locale, theme, scope: session.authScope, id });
      await tab.route('**/api/**', async route => {
        const req = route.request();
        const { pathname } = new URL(req.url());
        const problem = (status, code, extra) => route.fulfill({
          status, contentType: 'application/problem+json', json: { status, code, ...extra },
        });
        if (req.method() === 'GET') {
          if (pathname === '/api/session') return route.fulfill({ json: session });
          if (pathname === '/api/session/probe') return route.fulfill({ status: 204 });
          if (pathname === '/api/tokens') return route.fulfill({ json: { tokens: [] } });
          if (pathname === '/api/grants') return route.fulfill({ json: { grants: [] } });
          if (pathname === '/api/devices') {
            if (listStatus !== 200) return problem(listStatus, listStatus === 403 ? 'forbidden' : 'devices_unavailable');
            return route.fulfill({ json: { devices } });
          }
        }
        if (pathname === '/api/account/reauth/password' && req.method() === 'POST') {
          verifications++;
          return route.fulfill({ json: { ok: true } });
        }
        if (pathname === '/api/devices/' + id && req.method() === 'DELETE') {
          const headers = req.headers();
          deletes.push(headers['if-match']);
          if (req.postData() !== null || headers['x-console-auth-scope'] !== session.authScope ||
              headers['x-console-reauth-confirm'] !== (proxy ? '1' : undefined)) errors.push('Unexpected DELETE body or authorization');
          if (response === 'challenge') return problem(403, 'reauth_required', { reauth: { mode: 'builtin', hasPassword: true } });
          if (response === 'denied') return problem(403, 'forbidden');
          if (response === 'missing') return problem(404, 'not_found');
          if (response === 'stale') return problem(412, 'device_changed');
          if (response === 'failed-read') { listStatus = 503; return route.abort('failed'); }
          if (response === 'timeout') return route.abort('timedout');
          if (response === 'malformed') return route.fulfill({ json: {} });
          if (response === 'replacement') { main.generation = 'third'; return problem(503, 'action_unconfirmed'); }
          if (response === 'pending') await hold.promise;
          if (response === 'lost' || response === 'pending' || response === 'success') {
            devices.splice(0, 1);
            if (response === 'lost') return route.abort('connectionreset');
            return route.fulfill({ json: { ok: true, noticeCode: 'device_deleted' } });
          }
        }
        errors.push(req.method() + ' ' + pathname);
        return problem(405, 'method_not_allowed');
      });
      await tab.goto(origin + '/devices');
      await tab.locator('#device-second .device-more-btn').click();
      check(await opener(popup).isDisabled(), 'A missing generation allowed deletion');
      await tab.keyboard.press('Escape');
      const cardContent = await open();
      for (const value of [id.slice(1), id.toUpperCase(), ' ' + id, id + ' ', 'Shared name', 'DELETE']) {
        await input.fill(value);
        check(await confirm.isDisabled(), 'A mismatched ID enabled deletion');
      }
      await input.clear();
      await tab.keyboard.insertText(id);
      await prompt.getByRole('status').filter({ hasText: text('已匹配。', 'Exact match.') }).waitFor();
      await input.dispatchEvent('compositionstart');
      check(await confirm.isDisabled(), 'An active IME composition enabled deletion');
      await input.press('Enter');
      await input.dispatchEvent('compositionend');
      await input.press('Enter');
      check(await confirm.isEnabled() && !deletes.length, 'Enter submitted the ID');
      await input.press('Backspace');
      check(await confirm.isDisabled(), 'Editing a match did not lock the action');
      await input.fill(id);
      await input.press('Escape');
      await focused(menu);
      await menu.click();
      await button(popup, text('轮换令牌', 'Rotate token')).click();
      await focused(cancel);
      check(!await prompt.getByRole('textbox').count(), 'Token rotation required a typed target');
      await cancel.click();
      await focused(menu);
      await button(tab, text('紧凑列表', 'Compact list')).click();
      check(await open() === cardContent, 'List and card confirmations differ');
      await cancel.click();
      await focused(menu);
      check(await openFromDrawer() === cardContent, 'Drawer and card confirmations differ');
      await cancel.press('Enter');
      await focused(opener(drawer));
      await tab.keyboard.press('Escape');
      await focused(row.locator('.device-identity-button'));
      await open();
      await input.fill(id);
      main.generation = 'second';
      await refresh();
      await prompt.waitFor({ state: 'hidden' });
      check(!deletes.length, 'An obsolete confirmation submitted a request');
      if (width === 1656) {
        hold = Promise.withResolvers();
        response = 'pending';
        await openFromDrawer();
        await input.fill(id);
        await confirm.press('Enter');
        await opener(drawer).and(tab.locator('[aria-disabled=true]')).waitFor();
        await opener(drawer).press('Enter');
        check(!await prompt.count(), 'Pending deletion allowed a second drawer confirmation');
        hold.resolve();
        await row.waitFor({ state: 'detached' });
        await drawer.waitFor({ state: 'hidden' });
        await tab.waitForURL(origin + '/devices');
        check(deletes.join() === '"second"' && !verifications, 'A current L1 session repeated or lost the drawer request');
      } else if (width === 1366) {
        await open();
        await input.fill(id);
        listStatus = 403;
        await refresh();
        await prompt.waitFor({ state: 'hidden' });
        await row.waitFor({ state: 'detached' });
        listStatus = 200;
        await refresh();
        await row.waitFor();
        check(!deletes.length, 'Revoked device access left an actionable prompt');
        await open();
        await input.fill(id);
        session.userId = 'other-owner';
        session.authScope = 'b'.repeat(43);
        main.description = 'Other account';
        await tab.evaluate(value => sessionStorage.setItem('fixture-account', value), session.authScope);
        await Promise.all([tab.waitForEvent('framenavigated'), refresh()]);
        await row.getByText('Other account').waitFor();
        check(!await prompt.count() && !deletes.length, 'A different account inherited the old confirmation');
        await accept('denied');
        await notice(/do not have access/);
        await accept('missing');
        await notice(/not found/);
        await accept('stale');
        await notice(/removed or replaced/);
        await accept('timeout');
        await notice(/still includes/);
        await accept('malformed');
        await notice(/still includes/);
        await accept('replacement');
        await notice(/new registration/);
        await accept('failed-read');
        await notice(/Could not confirm/);
        await menu.click();
        check(await opener(popup).isDisabled(), 'An unverified deletion could be replayed');
        await tab.keyboard.press('Escape');
        listStatus = 200;
        await refresh();
        await tab.locator('.device-page [role=alert]').waitFor({ state: 'hidden' });
        hold = Promise.withResolvers();
        response = 'pending';
        await open();
        await input.fill(id);
        await confirm.evaluate(node => { node.click(); node.click(); });
        await menu.click();
        check(await opener(popup).isDisabled(), 'Pending deletion did not lock the menu');
        await tab.keyboard.press('Escape');
        await tab.locator('a[href="/versions"]:visible').first().click();
        await row.waitFor({ state: 'detached' });
        await tab.goBack();
        await menu.click();
        check(await opener(popup).isDisabled(), 'Navigation unlocked a pending deletion');
        await tab.keyboard.press('Escape');
        hold.resolve();
        await row.waitFor({ state: 'detached' });
        check(deletes.join() === [...Array(6).fill('second'), 'third', 'third'].map(v => JSON.stringify(v)).join(),
          'Wrong generation or duplicate request');
      } else if (proxy) {
        await accept('lost');
        await notice(/列表中已没有/);
        await row.waitFor({ state: 'detached' });
        check(deletes.join() === '"second"', 'A dropped reply replayed the write');
      } else {
        const inDrawer = locale === 'zh-CN';
        await accept('challenge', inDrawer ? openFromDrawer : open);
        await button(reauth, text('取消', 'Cancel')).click();
        await reauth.waitFor({ state: 'hidden' });
        if (inDrawer) {
          await focused(opener(drawer).and(tab.locator(':enabled:not([aria-disabled])')));
          await tab.keyboard.press('Escape');
          await drawer.waitFor({ state: 'hidden' });
        } else await focused(menu);
        check(deletes.length === 1 && !verifications, 'Cancelled authentication retried a request');
        await accept('challenge');
        await reauth.waitFor();
        main.generation = 'third';
        main.enabled = false;
        await refresh();
        await row.getByText(text('已禁用', 'Disabled'), { exact: true }).waitFor();
        await verify();
        await notice(text('无法核对当前设备', 'Cannot verify this device'));
        check(deletes.length === 2 && verifications === 1, 'Reauthentication applied to a new registration');
        await accept('challenge');
        await reauth.waitFor();
        response = 'success';
        await verify();
        await row.waitFor({ state: 'detached' });
        check(deletes.join() === '"second","second","third","third"' && verifications === 2,
          'A verified write lost its original generation or was retried twice');
      }
      check(!errors.length, errors.join('\n'));
      passed.push({ label, attempts: deletes.length, verifications });
    } finally {
      hold?.resolve();
      await tab.close();
    }
  }
  return passed;
}
