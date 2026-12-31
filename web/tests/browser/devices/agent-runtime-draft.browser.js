// Run with playwright-cli run-code --filename=tests/browser/devices/agent-runtime-draft.browser.js against local Vite.
async page => {
  const origin = new URL(page.url()).origin;
  const reports = [];
  for (const [width, height] of [[1366, 768], [1656, 1033], [390, 844], [320, 640]]) {
    for (const [locale, theme] of [['en', 'light'], ['zh-CN', 'dark']]) {
      const tab = await page.context().newPage();
      const id = [locale, theme, width].join(' ');
      const check = (ok, message) => { if (!ok) throw new Error(message); };
      const label = (zh, en) => locale === 'zh-CN' ? zh : en;
      const errors = [], writes = [];
      const device = {
        id: 'fixture-agent', generation: 'runtime-1', description: 'Runtime test', platform: 'linux',
        workspace: '/home/test', shell: '/bin/sh', enabled: true, online: true, mcpVisible: true, redactionMode: 'off', configStatus: 'unmanaged',
      };
      const summary = { authScope: 'a'.repeat(43), devices: [device], pendingApprovalCount: 0, sudoUntil: null };
      const path = '/api/devices/fixture-agent/runtime';
      const startup = { debug: false, logOutput: 'stdout' };
      let current = { revision: 'r1', state: startup };
      let getError = 0, putError = '', pending;
      const dialog = tab.getByRole('dialog', { name: label('Agent 运行设置', 'Agent runtime settings'), exact: true });
      const details = tab.getByRole('dialog', { name: 'fixture-agent', exact: true });
      const confirmation = tab.getByRole('alertdialog');
      const button = (scope, name) => scope.getByRole('button', { name, exact: true });
      const opener = button(details, label('运行设置', 'Runtime settings'));
      const cancel = scope => button(scope, label('取消', 'Cancel'));
      const directory = dialog.locator('.agent-runtime-path');
      const output = dialog.getByRole('combobox');
      const apply = button(dialog, label('应用', 'Apply'));
      const restore = dialog.locator('.agent-runtime-restore button');
      const undo = dialog.locator('.agent-runtime-undo');
      const dismiss = dialog.locator('.side-drawer-close');
      const reload = label('放弃修改并刷新', 'Discard and refresh');
      const discard = label('放弃修改', 'Discard changes');
      const approveRestore = button(confirmation, label('立即在设备上恢复', 'Restore on device now'));
      const unobscured = locator => locator.evaluate(el => {
        const visible = el.closest('.modal-body').getBoundingClientRect();
        const bounds = el.getBoundingClientRect();
        return bounds.top >= visible.top && bounds.bottom <= visible.bottom;
      });
      async function edit() {
        await output.selectOption('file');
        await directory.fill('/tmp/fixture-only');
        await dialog.locator('.agent-runtime-draft').waitFor();
        check(await unobscured(directory), 'editing the directory under the modal footer');
        check(await apply.isEnabled() && (await dialog.locator('.agent-runtime-current').innerText()).includes('stdout'),
          'pending file draft changed the active value');
      }
      async function changed() {
        const read = tab.waitForResponse(r => r.url() === origin + path && r.request().method() === 'GET');
        await tab.evaluate(() => window.runtimeChanged());
        await (await read).finished();
      }
      async function confirmClose(gesture) {
        await gesture();
        await confirmation.waitFor();
        check(await cancel(confirmation).evaluate(el => document.activeElement === el), 'discard had unsafe initial focus');
        await cancel(confirmation).click();
        await confirmation.waitFor({ state: 'hidden' });
        check(await directory.inputValue() === '/tmp/fixture-only' && !writes.length, 'canceled discard lost or sent draft');
      }
      async function fits() {
        check(await tab.evaluate(() => [...document.querySelectorAll('dialog[open], dialog[open] .modal-body, dialog[open] .modal-footer')]
          .every(el => el.scrollWidth <= el.clientWidth + 1)), 'dialog overflows');
      }
      tab.setDefaultTimeout(6000);
      tab.on('pageerror', error => errors.push(error.message));
      try {
        await tab.setViewportSize({ width, height });
        await tab.emulateMedia({ reducedMotion: 'reduce' });
        await tab.addInitScript(({ locale, theme, summary }) => {
          localStorage.setItem('remote-mcp.locale', locale);
          localStorage.setItem('remote-mcp.theme', theme);
          localStorage.setItem('remote-mcp.devices.view', 'cards');
          window.EventSource = class extends EventTarget {
            constructor() {
              super();
              const send = (event, data) => this.dispatchEvent(new MessageEvent(event, { data: JSON.stringify(data) }));
              window.runtimeChanged = () => send('devices', { deviceId: 'fixture-agent', kind: 'updated' });
              queueMicrotask(() => send('ready', summary));
            }
            close() {}
          };
        }, { locale, theme, summary });
        await tab.route('**/api/**', async route => {
          const req = route.request();
          const pathname = new URL(req.url()).pathname;
          const json = value => route.fulfill({ json: value });
          if (req.method() === 'GET') {
            if (pathname === '/api/session') return json({
              ...summary, userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user',
              authMode: 'proxy_header', authMethod: 'proxy_header',
            });
            if (pathname === '/api/devices') return json({ devices: [device] });
            if (pathname === '/api/grants') return json({ mcpUrl: 'https://example.test/mcp', devices: [device], grants: [] });
            if (pathname === '/api/tokens') return json({ mcpUrl: 'https://example.test/mcp', devices: [device], tokens: [] });
            if (pathname === path) return getError ? route.fulfill({ status: getError }) : json(current);
            return route.fulfill({ status: 404 });
          }
          if (pathname !== path || req.method() !== 'PUT') {
            errors.push('Unexpected write: ' + pathname);
            return route.fulfill({ status: 405 });
          }
          const body = req.postDataJSON();
          writes.push(body);
          if (pending) await pending.promise;
          if (putError) return route.fulfill({
            status: putError === 'agent_runtime_conflict' ? 409 : putError === 'agent_runtime_unconfirmed' ? 503 : 400,
            contentType: 'application/problem+json', json: { code: putError, detail: 'Synthetic rejection' },
          });
          current = { revision: current.revision + 'x', state: body.reset ? startup : {
            debug: body.debug, logOutput: body.logOutput, logDirectory: body.logDirectory, logFile: body.logDirectory + '/agent.log',
          } };
          return json(current);
        });
        await tab.goto(origin + '/devices');
        await tab.locator('#device-fixture-agent .device-identity-button').click();
        await opener.click();
        await dialog.locator('.agent-runtime-current').waitFor();
        check(await tab.locator('html').getAttribute('data-theme') === theme && await apply.isDisabled(), 'initial settings mismatch');
        await output.selectOption('file');
        await apply.click();
        check(await directory.evaluate(el => el.validity.valueMissing) && !writes.length,
          'missing a required file directory reached the Agent');
        await output.selectOption('stdout');
        check(await apply.isDisabled() && !await undo.count(), 'returning to active output kept a false dirty state');
        await edit();
        await fits();
        await confirmClose(() => tab.keyboard.press('Escape'));
        await confirmClose(() => dismiss.click());
        await confirmClose(() => cancel(dialog).click());
        await confirmClose(() => tab.mouse.click(4, 4));
        await confirmClose(() => tab.goBack());
        await undo.click();
        check(await output.inputValue() === 'stdout' && await apply.isDisabled() && !writes.length, 'local undo reached Agent');
        await edit();
        await tab.goBack();
        await button(confirmation, discard).click();
        await dialog.waitFor({ state: 'hidden' });
        await opener.and(tab.locator(':focus')).waitFor();
        check(await details.isVisible() && new URL(tab.url()).searchParams.get('device') === 'fixture-agent',
          'discard skipped its source drawer or lost focus');
        await tab.goForward();
        await output.waitFor();
        check(await output.inputValue() === 'stdout' && !writes.length, 'discarded draft returned');
        await tab.goBack();
        await dialog.waitFor({ state: 'hidden' });
        await opener.and(tab.locator(':focus')).waitFor();
        await opener.click();

        await edit();
        await restore.click();
        await approveRestore.waitFor();
        await tab.goBack();
        await confirmation.waitFor({ state: 'hidden' });
        check(await directory.inputValue() === '/tmp/fixture-only' && !writes.length, 'Back skipped restore review');
        await restore.click();
        await approveRestore.waitFor();
        const text = await confirmation.innerText();
        check(text.includes('fixture-agent') && text.includes('DEBUG') && text.includes(label('立即', 'immediately')) &&
          text.includes(label('放弃未应用', 'discard your pending')) && await cancel(confirmation).evaluate(el => el === document.activeElement),
          'restore review missing target, impact, draft warning or safe focus');
        await fits();
        await cancel(confirmation).click();
        check(await directory.inputValue() === '/tmp/fixture-only' && !writes.length, 'restore canceled after write');
        await restore.click();
        await approveRestore.waitFor();
        current = { revision: 'r2', state: { ...startup, debug: true } };
        await changed();
        await confirmation.waitFor({ state: 'hidden' });
        check(await restore.isDisabled() && !await apply.count() && !writes.length, 'stale restore confirmation survived');
        await button(dialog, reload).click();
        await cancel(confirmation).click();
        check(await directory.inputValue() === '/tmp/fixture-only', 'canceling a refresh discarded edits');
        await button(dialog, reload).click();
        await button(confirmation, reload).click();
        await dialog.getByRole('switch', { checked: true }).waitFor();
        await edit();
        putError = 'agent_runtime_log_destination';
        await apply.click();
        await dialog.getByText('Synthetic rejection').waitFor();
        check(await unobscured(dialog.getByText('Synthetic rejection')), 'failed apply left error out of view');
        check(await apply.isEnabled() && await directory.inputValue() === '/tmp/fixture-only' &&
          writes.length === 1 && writes[0].revision === 'r2' && writes[0].debug && writes[0].logOutput === 'file' &&
          writes[0].logDirectory === '/tmp/fixture-only' && !('reset' in writes[0]), 'invalid apply request or failed draft lost');
        putError = '';
        pending = Promise.withResolvers();
        await apply.click();
        await dialog.locator('form[aria-busy=true]').waitFor();
        await tab.keyboard.press('Escape');
        await tab.mouse.click(4, 4);
        await tab.goBack();
        await tab.waitForURL(origin + '/devices?device=fixture-agent');
        check(await dismiss.isDisabled() && await cancel(dialog).isDisabled() && await restore.isDisabled() &&
          await directory.isDisabled() && !await confirmation.count(), 'busy controls still actionable');
        pending.resolve();
        await dialog.getByText('/tmp/fixture-only/agent.log', { exact: true }).waitFor();
        await dialog.locator('.agent-runtime-draft').waitFor({ state: 'hidden' });
        check(await apply.isDisabled() && writes.length === 2, 'successful apply did not clear draft');
        await directory.fill('/tmp/pending-only');
        putError = 'agent_runtime_rejected';
        await restore.click();
        await approveRestore.click();
        await dialog.getByText('Synthetic rejection').waitFor();
        check(await directory.inputValue() === '/tmp/pending-only' && writes.length === 3 && writes[2].reset === true &&
          writes[2].revision === 'r2x' && Object.keys(writes[2]).length === 2, 'restore sent form fields or discarded rejected draft');
        putError = '';
        await restore.click();
        await approveRestore.click();
        await dialog.getByRole('switch', { checked: false }).waitFor();
        await dialog.locator('.agent-runtime-draft').waitFor({ state: 'hidden' });
        check(await output.inputValue() === 'stdout' && writes.length === 4 && writes[3].reset === true, 'restore did not reread settings');

        for (const code of ['agent_runtime_conflict', 'agent_runtime_unconfirmed']) {
          await edit();
          putError = code;
          await apply.click();
          await button(dialog, reload).waitFor();
          check(await directory.isDisabled() && await restore.isDisabled() && !await apply.count(), 'unsafe retry after ' + code);
          await button(dialog, reload).click();
          await button(confirmation, reload).click();
          await apply.waitFor();
          await dialog.locator('.agent-runtime-draft').waitFor({ state: 'hidden' });
        }
        putError = '';
        pending = Promise.withResolvers();
        await restore.click();
        await approveRestore.waitFor();
        check(!(await confirmation.innerText()).includes(label('放弃未应用', 'discard your pending')), 'clean restore warned about a draft');
        await approveRestore.click();
        await dialog.locator('form[aria-busy=true]').waitFor();
        await tab.goBack();
        await tab.waitForURL(origin + '/devices?device=fixture-agent');
        check(await dismiss.isDisabled() && await restore.isDisabled() && !await confirmation.count(), 'clean restore allowed navigation');
        pending.resolve();
        await dialog.locator('form[aria-busy=false]').waitFor();
        check(writes.length === 7 && writes[6].reset && writes[6].revision === 'r2xx', 'unexpected clean restore payload or retry');
        await edit();
        await restore.click();
        getError = 403;
        await changed();
        await confirmation.waitFor({ state: 'hidden' });
        await dialog.getByRole('alert').waitFor();
        check(!await output.count() && !await directory.count() && !await restore.count() && !await dialog.locator('.agent-runtime-current').count(),
          'access denial retained a privileged snapshot or actions');
        getError = 503;
        await changed();
        check(!await output.count() && !await dialog.locator('.agent-runtime-current').count(), 'unavailable read revived denied data');
        check(writes.length === 7 && !errors.length, 'unexpected write or client errors');
        reports.push(id);
      } catch (error) {
        throw new Error([id, ...errors, error.message].join('\n'));
      } finally {
        pending?.resolve();
        await tab.close();
      }
    }
  }
  return reports;
}
