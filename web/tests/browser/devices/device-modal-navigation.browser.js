// Run against a local Vite console with playwright-cli run-code --filename=tests/browser/devices/device-modal-navigation.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const passed = [];
  for (const [width, height, locale] of [[1366, 768, 'en'], [390, 844, 'zh-CN'], [320, 640, 'en']]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(5000);
    const errors = [];
    const check = (ok, message) => { if (!ok) throw new Error(message); };
    const label = (zh, en) => locale === 'zh-CN' ? zh : en;
    tab.on('pageerror', error => errors.push(error.message));
    const query = '/fixture-hosts/';
    const devices = Array.from({ length: 24 }, (_, index) => ({
      id: 'pc-' + String(index).padStart(2, '0'), generation: 'original-' + index, platform: 'linux',
      description: 'Example ' + index, workspace: query + index, shell: '/bin/sh', enabled: true,
      canRead: true, canEdit: true, configStatus: 'applied', mcpVisible: true, online: true, redactionMode: 'off',
      agent: { os: 'linux', arch: 'amd64', version: 'v1.0.0', variant: 'standard', canUpdate: true },
    }));
    const device = devices.at(-1);
    const summary = { authScope: 'q'.repeat(43), devices, pendingApprovalCount: 0, sudoUntil: null };
    const session = {
      ...summary, role: 'user', userId: 'owner', username: 'owner', displayName: 'Owner',
      authMode: 'proxy_header', authMethod: 'proxy_header',
    };
    const listURL = origin + '/devices?status=online';
    const detailURL = listURL + '&device=' + device.id;
    const row = tab.locator('#device-' + device.id);
    const search = tab.locator('.device-page').getByRole('searchbox');
    const openDetail = row.locator('.device-identity-button');
    const drawer = tab.locator('dialog.modal--drawer[open]');
    const editor = tab.locator('dialog[open]:not(.modal--drawer):not([role=alertdialog])');
    const prompt = tab.getByRole('alertdialog');
    const button = (scope, name) => scope.getByRole('button', { name, exact: true });
    const confirm = button(prompt, label('放弃修改', 'Discard changes'));
    const cancel = button(prompt, label('取消', 'Cancel'));
    const context = drawer.locator('[data-device-indicator=context]');
    const redaction = drawer.locator('[data-device-indicator=redaction]');
    const review = button(drawer, label('自动审查规则', 'Automatic review rules'));
    const field = editor.locator('textarea[name=context]');
    const rule = editor.locator('input[placeholder="corp-[0-9]{6}"]');
    const position = el => el.evaluate(node => node.scrollTop);
    const focused = el => el.and(tab.locator(':focus')).waitFor();
    const inDrawer = async el => {
      await focused(el);
      await tab.waitForFunction(() => !history.state.usr?.deviceModal);
      check(tab.url() === detailURL && !await editor.count() && !await prompt.count(), 'Skipped or orphaned a layer');
      check(await el.evaluate(node => {
        const area = node.closest('.side-drawer-body').getBoundingClientRect();
        const rect = node.getBoundingClientRect();
        return rect.top >= area.top - 1 && rect.bottom <= area.bottom + 1;
      }), 'The restored action is outside the visible drawer');
    };
    const discard = async (input, draft) => {
      await input.fill(draft);
      const body = editor.locator('.modal-body');
      const top = await position(body);
      await tab.goBack();
      await focused(cancel);
      check(await tab.evaluate(() => document.querySelectorAll('dialog[open]').length) === 3, 'Back removed the editor or drawer');
      await tab.goBack();
      await focused(input);
      check(await input.inputValue() === draft && await position(body) === top, 'Cancel lost draft, focus or scrolling');
      await input.press('Escape');
      await cancel.click();
      await focused(input);
      check(await input.inputValue() === draft && await position(body) === top, 'Cancel button lost the input position');
      await input.press('Escape');
      await confirm.click();
    };
    let pending;
    try {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ reducedMotion: 'reduce' });
      await tab.addInitScript(({ summary, locale }) => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', locale === 'en' ? 'light' : 'dark');
        if (!sessionStorage.getItem('view-ready')) {
          localStorage.setItem('remote-mcp.devices.view', 'cards');
          sessionStorage.setItem('view-ready', 'true');
        }
        window.EventSource = class extends EventTarget {
          constructor() {
            super();
            const send = (event, data) => this.dispatchEvent(new MessageEvent(event, { data: JSON.stringify(data) }));
            window.replaceDevice = () => send('devices', { deviceId: summary.devices.at(-1).id, kind: 'updated' });
            queueMicrotask(() => send('ready', summary));
          }
          close() {}
        };
      }, { summary, locale });
      await tab.route('**/api/**', async route => {
        const request = route.request();
        const path = new URL(request.url()).pathname;
        const json = value => route.fulfill({ json: value });
        if (path === '/api/updates/compatible-versions' && request.method() === 'POST') return json({
          versions: [{ version: 'v2.0.0', publishedAt: '2026-02-01T00:00:00Z', selectionId: 'fixture-release', prerelease: false }],
        });
        if (request.method() !== 'GET') errors.push(request.method() + ' ' + path);
        if (path === '/api/session') return json(session);
        if (path === '/api/devices') {
          if (pending) await pending.promise;
          return json({ devices, updatesConfigured: true, releaseSourceUrl: 'https://example.test/releases' });
        }
        if (path === '/api/grants') return json({ grants: [] });
        if (path === '/api/tokens') return json({ tokens: [] });
        if (path.endsWith('/context')) return json({ context: '', maxBytes: 8192, recommendedBytes: 1024 });
        if (path.endsWith('/review-rules')) return json({ instructions: '', maxRunes: 1024, revision: 'r1' });
        if (path.endsWith('/output-redaction')) return json({
          outputRedaction: { enabled: false, publicIPs: false, phones: false, privateIPs: false, rules: [], exceptions: [] },
          baseline: { enabled: false, publicIPs: false, phones: false, privateIPs: false, ruleCount: 0 }, revision: 'r1',
        });
        return route.fulfill({ status: 404 });
      });

      await tab.goto(listURL);
      await search.fill(query);
      await openDetail.focus();
      const scroll = tab.locator('.device-page [data-page-scroll]');
      const top = await position(scroll);
      check(top > 0, 'Expected a scrolled source list');
      await openDetail.press('Enter');
      await context.focus();
      const drawerTop = await position(drawer.locator('.side-drawer-body'));
      await context.press('Enter');
      await field.waitFor();
      check(!(await editor.locator('h2').innerText()).includes(device.id), 'Redundant device ID');
      check(await tab.evaluate(query => !JSON.stringify(history.state).includes(query), query), 'Private search in history');
      await discard(field, 'draft-for-this-registration');
      await inDrawer(context);
      check(Math.abs(await position(drawer.locator('.side-drawer-body')) - drawerTop) <= 1, 'Lost drawer position');
      await tab.keyboard.press('Tab');
      await focused(review);
      await tab.goForward();
      check(await field.inputValue() === '', 'Forward replayed discarded text');
      await editor.locator('.side-drawer-close').click();
      await inDrawer(context);
      await review.click();
      await editor.locator('textarea[name=instructions]').waitFor();
      await tab.goBack();
      await inDrawer(review);
      await redaction.click();
      await button(editor, label('添加规则', 'Add rule')).click();
      await discard(rule, 'FIXTURE-[0-9]+');
      await inDrawer(redaction);
      await tab.goBack();
      await focused(openDetail);
      check(tab.url() === listURL && await search.inputValue() === query && Math.abs(await position(scroll) - top) < 2,
        'Lost list search, status, position or focus');
      await tab.goForward();
      await drawer.waitFor();
      await tab.goForward();
      await button(editor, label('添加规则', 'Add rule')).waitFor();
      check(!await rule.count(), 'Forward replayed a discarded rule');
      await tab.keyboard.press('Escape');
      await inDrawer(redaction);
      await drawer.locator('.device-detail-lifecycle summary').click();
      const remove = drawer.locator('.device-detail-lifecycle .danger');
      await remove.click();
      await focused(cancel);
      await tab.goBack();
      await inDrawer(remove);
      await tab.keyboard.press('Escape');
      await focused(openDetail);

      const more = row.locator('.device-more-btn');
      await more.click();
      await tab.locator('.menu-popover [data-device-indicator=context]').click();
      await field.fill('menu draft');
      check((await editor.locator('h2').innerText()).includes(device.id), 'Direct editor lost the target ID');
      await field.press('Escape');
      await confirm.click();
      await focused(more);
      check(tab.url() === listURL && !await drawer.count(), 'Direct editor invented a drawer');
      await tab.evaluate(() => localStorage.setItem('remote-mcp.devices.view', 'compact'));
      await tab.reload();
      const compact = width < 500 ? more : row.locator('[data-device-indicator=context]');
      const openCompact = async () => {
        await compact.click();
        if (width < 500) await tab.locator('.menu-popover [data-device-indicator=context]').click();
      };
      await openCompact();
      await field.fill('compact draft');
      await tab.goBack();
      await confirm.click();
      await focused(compact);
      check(tab.url() === listURL && !await drawer.count(), 'Compact row editor lost its source');

      await tab.goto(detailURL);
      await context.click();
      await field.waitFor();
      await tab.goBack();
      await inDrawer(context);
      await tab.keyboard.press('Escape');
      await tab.waitForURL(listURL);
      await openDetail.click();
      await context.click();
      await field.fill('retired draft');
      await field.press('Escape');
      await confirm.waitFor();
      device.generation = 'replaced';
      await tab.evaluate(() => window.replaceDevice());
      await tab.waitForURL(listURL);
      check(!await tab.locator('dialog[open]').count(), 'Rebuilt device inherited a draft or confirmation');
      await openDetail.click();
      await context.click();
      check(await field.inputValue() === '', 'Same ID inherited prior registration text');
      await tab.goBack();
      await inDrawer(context);
      device.generation = 'replaced-again';
      await tab.goForward();
      await tab.waitForURL(listURL);
      check(!await tab.locator('dialog[open]').count(), 'Forward reopened the editor for a replacement device');
      await openCompact();
      await field.waitFor();
      await tab.goBack();
      await focused(compact);
      devices.pop();
      await tab.goForward();
      await row.waitFor({ state: 'detached' });
      await tab.waitForFunction(() => !history.state.usr?.deviceModal);
      check(!await tab.locator('dialog[open]').count(), 'Forward restored an editor after device deletion');
      devices.push(device);

      if (locale === 'en') {
        await tab.goto(origin + '/versions');
        const checkDevice = tab.getByRole('checkbox', { name: 'Select device ' + device.id, exact: true });
        await checkDevice.check();
        await button(tab, 'Set target…').click();
        const target = editor.locator('select[name=version]');
        await target.selectOption('fixture-release');
        await button(editor, 'Review changes').click();
        pending = Promise.withResolvers();
        const checking = tab.waitForRequest(origin + '/api/devices');
        await button(editor, 'Confirm switch').click();
        await checking;
        await tab.goBack();
        await editor.waitFor({ state: 'hidden' });
        await tab.goForward();
        pending.resolve();
        pending = null;
        check(await target.inputValue() === '', 'Old confirmation survived a pending verification and Forward');
        await tab.goBack();
        await editor.waitFor({ state: 'hidden' });
        check(await checkDevice.isChecked(), 'The batch selection was lost');
      }
      check(!errors.length, errors.join('\n'));
      passed.push(width);
    } catch (error) {
      const state = await tab.evaluate(() => [location.href, history.state, document.activeElement?.outerHTML.slice(0, 180),
        Array.from(document.querySelectorAll('dialog[open] h2')).map(el => el.innerText)]);
      throw new Error([width, error.message, errors, JSON.stringify(state)].join('\n'));
    } finally {
      pending?.resolve();
      await tab.close();
    }
  }
  return { passed };
}
