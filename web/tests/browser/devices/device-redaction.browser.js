// Run with playwright-cli run-code --filename=tests/browser/devices/device-redaction.browser.js against a local Console.
async page => {
  const origin = new URL(page.url()).origin;
  const reports = [];
  for (const locale of ['zh-CN', 'en']) for (const theme of ['dark', 'light']) {
    for (const [width, height] of [[390, 844], [320, 640], [1366, 768]]) {
      const context = await page.context().browser().newContext({
        viewport: { width, height }, hasTouch: width < 500, reducedMotion: 'reduce',
      });
      const tab = await context.newPage();
      tab.setDefaultTimeout(5000);
      const id = [locale, theme, width].join(' ');
      const label = (zh, en) => locale === 'zh-CN' ? zh : en;
      const check = (ok, message) => { if (!ok) throw new Error(message); };
      const errors = [], requests = [];
      const device = { id: 'workstation', generation: 'g1', description: 'Example', platform: 'linux',
        workspace: '/work', shell: '/bin/sh', enabled: true, online: true, mcpVisible: true, redactionMode: 'off' };
      const session = { authScope: 'r'.repeat(43), role: 'user', userId: 'owner', displayName: 'Example',
        authMode: 'proxy_header', authMethod: 'proxy_header', pendingApprovalCount: 0, devices: [device] };
      const baseline = { enabled: theme === 'light', publicIPs: false, phones: false, privateIPs: false, ruleCount: 0 };
      const outputRedaction = { enabled: false, publicIPs: false, phones: false, privateIPs: false, rules: [], exceptions: [] };
      const example = 'build-1234  192.0.2.17  demo work item';
      const masked = 'build-1234  [redacted]  demo work item';
      const dialog = tab.locator('dialog[open]:has(.device-redaction)');
      const button = (zh, en) => dialog.getByRole('button', { name: label(zh, en), exact: true });
      const run = button('预览脱敏', 'Preview redaction');
      const sample = dialog.locator('.redaction-fields > label > textarea:not([readonly])');
      const result = dialog.locator('textarea[readonly]');
      const status = dialog.locator('.redaction-preview-status');
      const failure = dialog.locator('.notice-error');
      const back = button('返回规则', 'Back to rules');
      const publicIPs = dialog.getByRole('checkbox', { name: label('公网 IP', 'Public IPs') });
      const save = button('保存设备规则', 'Save device rules');
      const focus = control => control.and(tab.locator(':focus')).waitFor();
      const activate = async control => {
        if (theme === 'light') {
          await control.focus();
          await tab.keyboard.press('Enter');
        } else if (width < 500) await control.tap();
        else await control.click();
      };
      async function visible(control) {
        const bounds = await control.evaluate(el => {
          const body = el.closest('.modal-body');
          const rect = el.getBoundingClientRect(), viewport = body.getBoundingClientRect();
          return { top: Math.floor(rect.top), bottom: Math.ceil(rect.bottom),
            start: Math.floor(viewport.top), end: Math.ceil(viewport.bottom), overflow: body.scrollWidth - body.clientWidth };
        });
        check(bounds.top >= bounds.start && bounds.bottom <= bounds.end && bounds.overflow < 2,
          'Preview outside the dialog body ' + JSON.stringify(bounds));
        return bounds;
      }
      let release;
      const pending = new Promise(resolve => { release = resolve; });
      tab.on('pageerror', error => errors.push(error.message));
      try {
        await tab.addInitScript(({ locale, theme }) => {
          localStorage.setItem('remote-mcp.locale', locale);
          localStorage.setItem('remote-mcp.theme', theme);
          localStorage.setItem('remote-mcp.devices.view', 'cards');
          window.EventSource = class extends EventTarget { close() {} };
        }, { locale, theme });
        await tab.route('**/api/**', async route => {
          const req = route.request(), { pathname } = new URL(req.url());
          const path = '/api/devices/workstation/output-redaction';
          if (req.method() === 'GET') {
            if (pathname === '/api/session') return route.fulfill({ json: session });
            if (pathname === '/api/devices') return route.fulfill({ json: { devices: [device], updatesConfigured: false } });
            if (pathname === path) return route.fulfill({ json: { outputRedaction, baseline, revision: 'r1' } });
          }
          if (pathname === path + '/preview' && req.method() === 'POST') {
            const data = req.postDataJSON();
            requests.push(data);
            if (requests.length === 1) await pending;
            if (requests.length === 2) return route.fulfill({ status: 405, body: 'Method Not Allowed' });
            if (data.outputRedaction.rules[0]?.pattern === '[') return route.fulfill({
              status: 400, contentType: 'application/problem+json',
              json: { code: 'output_redaction_invalid', errors: [{ field: 'rules[0].pattern', code: 'invalid' }] },
            });
            return route.fulfill({ json: { preview: data.sample === example ? masked : data.sample,
              baselinePreview: data.sample, revision: 'r1' } });
          }
          errors.push(req.method() + ' ' + pathname);
          return route.fulfill({ status: 404 });
        });
        await tab.goto(origin + '/devices');
        await tab.locator('#device-workstation .device-more-btn').click();
        await tab.locator('.menu-popover').getByRole('button', { name: label('输出脱敏', 'Output redaction') }).click();
        await publicIPs.check();
        await sample.fill(example);
        check(!await result.count() && !requests.length && await save.isEnabled(), 'Empty preview or unexpected submission');
        await activate(run);
        const loading = button('正在试算…', 'Previewing…');
        await loading.waitFor();
        await focus(loading);
        await visible(loading);
        check(await loading.isDisabled() && await save.isDisabled() && await sample.isDisabled(), 'Preview was not serialized');
        release();
        await status.waitFor();
        await focus(dialog.locator('.redaction-fields[role=group]'));
        const feedback = await visible(status);
        const before = await visible(result.first()), after = await visible(result.last());
        check((await status.innerText()).includes(label('有变化', 'Output changed')) && await result.count() === 2 &&
          await result.first().inputValue() === example && await result.last().inputValue() === masked, 'Wrong comparison');
        check(await dialog.getByRole('textbox', { name: baseline.enabled ? label('仅使用当前全局基线', 'Current baseline only')
          : label('原文（全局基线未启用）', 'Original text (global baseline off)'), exact: true }).isVisible(), 'Wrong baseline label');
        check(requests.length === 1 && !requests[0].outputRedaction.enabled && requests[0].outputRedaction.publicIPs &&
          await dialog.getByRole('switch').getAttribute('aria-checked') === 'false', 'Preview enabled or saved rules');
        await activate(back);
        await focus(publicIPs);
        await visible(publicIPs);
        await activate(run);
        await failure.waitFor();
        await focus(dialog.locator('[role=group]:has(.notice-error)'));
        await visible(failure);
        check(!await result.count() && (await failure.innerText()).includes(label('不支持脱敏预览', 'preview is unavailable')) &&
          !await failure.getByRole('button', { name: label('关闭', 'Dismiss'), exact: true }).count(), 'Ambiguous 405 notice');
        await activate(button('收起提示', 'Hide message'));
        await focus(run);
        await visible(run);
        check(!await failure.count() && await publicIPs.isChecked() && await sample.inputValue() === example &&
          await save.isEnabled(), 'Dismissing the notice discarded the draft');
        await activate(button('添加规则', 'Add rule'));
        const name = dialog.locator('.redaction-rule-editor input').first();
        const pattern = dialog.locator('.redaction-rule-editor input[dir=ltr]');
        await focus(name);
        await visible(name);
        await name.fill('Example rule');
        await pattern.fill('[');
        await activate(run);
        await failure.waitFor();
        await visible(failure);
        await activate(back);
        await focus(pattern);
        await visible(pattern);
        check(await pattern.inputValue() === '[' && await name.inputValue() === 'Example rule' &&
          await sample.inputValue() === example && await pattern.getAttribute('aria-invalid') === 'true', 'Lost field-level error');
        await pattern.fill('test-[0-9]+');
        await sample.fill('no match');
        await activate(run);
        await status.waitFor();
        check((await status.innerText()).includes(label('无变化', 'Output unchanged')) && requests.length === 4,
          'No-change result reported as changed or duplicate requests');
        await activate(back);
        await focus(pattern);
        await activate(button('取消', 'Cancel'));
        await focus(dialog.getByRole('switch'));
        check(!await dialog.locator('.redaction-rule').count() && !await result.count() && !await publicIPs.isChecked() &&
          await save.isDisabled() && await sample.inputValue() === 'no match', 'Cancel did not discard just the rule edits');
        check(!errors.length, errors.join(', '));
        reports.push([id, feedback.top, before.top, after.top, after.bottom, after.end]);
      } catch (error) {
        throw new Error([id, tab.url(), ...errors, error.message].join(' · '));
      } finally {
        release();
        await context.close();
      }
    }
  }
  return reports;
}
